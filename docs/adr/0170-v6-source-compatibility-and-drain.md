# ADR 0170 — Prove compatibility before automatic bare v6 promotion

- Status: Superseded (2026-12-28)
- Date: 2026-12-27
- Reviewers: ReviewSensei maintainers and the Release Marshal.
- Related issue: [#146](https://github.com/malsabbagh/review-sensei/issues/146) (rollout and writer-drain acceptance).
- PR: pending

## Superseded

Superseded on 2026-12-28. Bare `v6` is operated as a rolling green-`main` source channel that always auto-promotes on exact green protected-`main` CI when `V6_SOURCE_AUTO_PROMOTION=true` (subject to full CI, installed `v6` entry smoke, candidate workflow/package-pair surface validation, forward-only history, and the signed old-object lease). `v6-stable` carries the vetted PyPI release gate.

## Context

Bare `@v6` follows protected main through an existing signed, source-only
promotion. Comparing workflow bytes can mistake prose or an inert optional
interface addition for a consumer change. Conversely, stable input names and
green CI cannot prove that a new routing policy, execution step, or recovery
format works with all existing consumers and writers.

## Decision

With the existing activation flag enabled, an exact green main automatically
promotes when the surface is unchanged or demonstrably compatible. The
initial proof recognizes plain header documentation and appended optional,
empty-default callable inputs that are unobserved by an otherwise unchanged
workflow. It preserves managed setup/channel markers, prior input semantics,
job definitions, run steps, and package checks. The read-only job verifies
the parsed YAML matches the proof; the signer independently repeats the
bounded lexical proof. The exact managed caller and installed candidate gates
still apply. Unknown changes fail closed but are not labeled incompatibilities.

A behavioral change requires evidence for existing consumers and a bounded
affected-cohort drain when old and new writers cannot safely coexist. This
change does not authorize or implement that drain. Its required producer and
consumer contract is:

1. Bind the drain to the old signed object and peeled source, exact candidate
   source, current protected CI run and attempt, and a complete affected
   cohort from the authority that admits writers. An open-PR list, caller
   workflow runs, or expired timer alone cannot establish that completeness.
2. Apply an authorized, scoped fence that prevents new incompatible old
   writers while allowing admitted work to finish or reconcile. A bounded
   waiter observes the authoritative cohort, preserving unknown reservations,
   obligations, and results instead of cancelling or clearing them.
3. A settled receipt binds the cohort and fence generation, observation time
   and freshness, completion of all relevant writes and reservations, and
   the still-held fence to the selected release. Missing coverage, stale
   evidence, or an unresolved obligation stops the cutover. Read access to a
   per-PR status endpoint is not release-level inventory or fence authority.
4. The existing signer keeps its exact old-object write lease and rechecks the
   current CI, candidate, and live fence before the single leased move.
   Only the authorized coordinator can release the fence after reconciliation.
   Read back the new signed object and retain the normal validator result.

## Scope

Only bare source `@v6` admission and operator diagnostics. No changes to
credentials, writer admission, signatures, branch protection, release flags,
stable tags, PyPI or npm. Behavioral changes such as [#888](https://github.com/malsabbagh/review-sensei/pull/888)'s
opt-in executor and [#905](https://github.com/malsabbagh/review-sensei/pull/905)'s
routing transition are not qualified by declaration compatibility alone.

## Consequences

Eligible main pushes need no manual tag step. Non-compatible phases retain a
specific reason and never produce a signer lease. A reviewed candidate with
unproven runtime compatibility still uses the current manual runbook until a
separate authorized drain integration exists.

## Alternatives considered

Always tagging green main would skip evidence needed for behavioral changes.
Continuing byte equality would keep rejecting provably inert changes. Adding
a parser or executing candidate workflow code inside the signer would enlarge
the signing environment unnecessarily.

## Validation

Synthetic tests prove header and inert declaration acceptance through
admission and signing, and refusal of observable, required, duplicate, or
nonempty-default additions, modified setup markers, invalid workflow data and
runtime drift. The PR runs the existing full CI and installed-candidate
contracts. Neither synthetic scenario proves a deployed lease settled.

## Rollout and rollback

Use the normal exact-head review and CI gates. This PR does not move `v6`
or change activation. Reverting the classifier restores byte equality for
future promotions; it does not roll back a signed tag.

## Follow-up work

Define, authorize and qualify the release-level cohort/fence/settlement
producer independently, with compatibility evidence for behavior or
recovery-contract changes. Continue to hold when the evidence is unavailable.
