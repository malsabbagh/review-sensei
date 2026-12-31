# ADR 0177 · Offline knowledge snapshot admission

- Status: Proposed
- Date: 2026-12-31
- Reviewers: ReviewSensei maintainers
- Issues: [#938](https://github.com/malsabbagh/review-sensei/issues/938), [#939](https://github.com/malsabbagh/review-sensei/issues/939)

## Context

A host may supply an immutable projection of source observations for advisory
architecture analysis. A producer can omit evidence or assert a policy.
ReviewSensei owns the authority to determine local review and audit coverage.

## Decision

Use a bounded local JSON reader with an independently supplied grant and Git
root bindings. Require producer, extractor, scope, policy, commit, tree and
content pins. Check permitted paths before opening source objects. Verify each
fact against the exact local regular blob and cited line span. Refuse unsupported
facts with a redacted diagnostic.

## Scope

The standalone preview accepts explicitly supplied `sensei.knowledge/1` bytes.
It reads local Git objects and emits status and counters. The product imports
no producer runtime or external database. Native requests, approvals and
workspace v1 retain their existing entry points.

## Consequences

The host is responsible for choosing a trusted producer and independently
authorizing each root and path. An admitted artifact attests byte and scope
agreement. Meaning and coverage require native analysis. A missing local
object requires fresh input or an independently available pinned checkout.

## Alternatives considered

A shared runtime or imported database would add a dependency and make local
authorization harder to verify. Reading the portable projection keeps the
authorization boundary explicit and supports offline use.

## Validation

Run the synthetic two-repository admission tests through both the reader and
the normal CLI. Exercise wrong pins, altered content, a narrowed grant,
incomplete coverage, and unsupported schema and fact kinds. Run the existing
audit, sanitization, usage and workspace tests with local fixtures.

## Rollout and rollback

Select the explicit CLI command or library call per invocation. Omit selection
for new runs to disable the feature. Original requests, receipts and native
audit authority need no migration.

## Follow-up work

[#939](https://github.com/malsabbagh/review-sensei/issues/939) integrates advisory
impact leads with independent native coverage.


## Amendment · Independent impact coverage

The optional static audit impact view uses pinned native base and candidate
file inventories before reading snapshot facts. Old and new import edges
retain affected callers and renamed endpoints. Policy dependencies remain
part of the required inventory. The same native reverse traversal invalidates
cached evidence when source, dependencies or policy change.

Only locally corroborated snapshot citations enter the advisory union.
The output exposes grant-permitted paths and outcome counts. Native coverage,
findings, retries and cache receipts depend on original source and independently
approved rules. If native impact cannot be enumerated within its budget, run
the full candidate audit and mark impact incomplete. An unverified required
snapshot stops the opt-in operation before writing local results.

Validate unchanged and changed caller sets, renamed paths, stale peers and
cache invalidation. A separate client-owner fixture checks 27→9, 9→3 and
3→3 while omitting gateway observations from the supplied projection.
