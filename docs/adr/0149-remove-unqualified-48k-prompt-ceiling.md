# ADR 0149: Remove the 48 KiB prompt ceiling and set 256 KiB built-in limits

Status: Proposed
Date: 2026-12-12
Decision owner: ReviewSensei maintainers
Related issue: none; user-directed follow-up to the PR #692 review hold
Related PR: #726, #727
Amends: [ADR 0067](0067-shared-review-work-mechanics.md),
[ADR 0137](0137-operational-limits-title-policy-and-quota-boundaries.md) and
[ADR 0147](0147-serialized-review-request-admission.md).

## Context

Unified work clamped every unqualified provider to
`LEGACY_ASSESSMENT_PROMPT_BYTES` (49,152 UTF-8 bytes) for discovery and
reassessment. The hosted v6 runner never supplies `ProviderCapabilities`, so
every configured provider and model was admitted as unknown and received the
same 48 KiB ceiling regardless of its actual context window. Reply
reassessment, prior-finding verification and human assessment kept their own
48 KiB caps, and conversation replies a 64 KiB cap.

Hunk subdivision lets ordinary discovery work fit that ceiling, but a targeted
follow-up relationship is atomic: it needs the whole requested sibling or
reference. On PR #692 one such relationship rendered to 75,146 bytes, stayed
pending as `mandatory-context-and-evidence-oversized`, left its batch partial
and placed a fail-closed v6 hold on the pull request.

## Decision

Remove `LEGACY_ASSESSMENT_PROMPT_BYTES` and the unqualified clamp. Add
`review_sensei.budgets.MIN_PROMPT_BYTES = 262,144` (256 KiB) as the floor for
every built-in per-request prompt ceiling:

- `ReviewWorkBudgets.batch_prompt_bytes` defaults to `MIN_PROMPT_BYTES`. An
  explicit `advanced.review_work.batch_prompt_bytes` remains an operator
  choice from 1 byte up to the packaged 4 MiB ceiling.
- Unqualified discovery and reassessment admit prompts up to the intersection
  of that target, `ReviewLimits.max_prompt_bytes` (4 MiB) and the run's
  `ResourceBudget.max_prompt_bytes` (1 MiB default).
- Conversation replies, legacy human assessment, hosted reply reassessment
  (`MAX_REASSESSMENT_PROMPT_BYTES`) and prior-finding verification
  (`MAX_VERIFICATION_PROMPT_BYTES`) use `MIN_PROMPT_BYTES`.
- `ReviewWorkBudgets.batch_diff_bytes` defaults to `MIN_PROMPT_BYTES`. An
  explicit value remains an operator choice from 1 byte up to the 1 MiB diff
  ceiling.
- The primary diff partition's built-in byte cap
  (`DEFAULT_PRIMARY_BATCH_MAX_BYTES`) is `MIN_PROMPT_BYTES`. Hosted preparation
  raises that default to the effective prompt ceiling when the caller did not
  pass a smaller cap, so a raw diff is not cut while its measured prompt still
  fits.
- Qualified capabilities still intersect the ceiling with native context
  headroom; a qualified model window is a measured limit, not a configured one.

`EffectiveWorkBudget.effective_prompt_ceiling_bytes` returns the ceiling only.
The `clamped_by_legacy_48k` overflow diagnostic and the
`legacy_unqualified_prompt_bytes` G09 boundary contract are removed.

Unchanged: every other G09 boundary, including the 1 MiB per-request diff
ceiling, the never-truncate rule and the atomic
relationship rule (an overflow above the new ceiling still stays pending);
response and output caps; total prompt/output budgets; exact wire admission and
adapter `max_wire_input_bytes` limits.

## Scope

Core budget admission, the unified
discovery/reassessment planners, conversation and human-assessment prompts,
hosted v6 fresh analysis, reply reassessment and prior-finding verification,
and their tests and documentation. No hosted workflow bytes, permissions or
release channel change.

## Consequences

- Unqualified providers receive prompts up to 256 KiB. ReviewSensei still does
  not know their context window. A backend that silently truncates input beyond
  its configured context would review incomplete evidence while the run reports
  it as admitted. Operators can lower `advanced.review_work.batch_prompt_bytes`
  for such a backend; reply reassessment and prior-finding verification have no
  configuration override.
- An existing `.reviewsensei.yml` that sets `batch_prompt_bytes` keeps its
  value; only the default changes.
- Larger prompts take longer; the per-request timeout and run deadline are
  unchanged.
- Fewer, larger batches change plan and batch identities. In-flight recovery
  holds bound to the old budget digest do not match the new plan and need the
  normal hold-recovery procedure.

## Alternatives considered

- Qualify capabilities for the configured provider/model through a trusted
  packaged registry and keep 48 KiB only for unknown endpoints. Preserves the
  capacity guarantee; not selected by the maintainer.
- Also reject configured targets below 256 KiB. Not selected: the floor binds
  built-in limits, while an explicit operator value is a deliberate choice.
- Refuse unqualified providers in v6. Blocks every current hosted configuration
  until qualification exists.
- Keep the ceiling and split atomic relationships. Rejected by ADR 0067 and the
  shared-review-work contract: fragments cannot settle a relationship.

## Validation

Ruff, mypy and the checkout suite. Tests that exercise the built-in ceilings
use fixtures larger than 256 KiB; tests of configured targets keep setting
small explicit values. Remote branch-protection CI remains authoritative.

## Rollout and rollback

Ships with the next core and hosted release through the normal Release Marshal
runbook. Rollback restores the constant, the two clamps in
`ReviewWorkBudgets.effective`, the previous per-route caps and the G09 boundary
entry.

## Follow-up work

- Trusted provider/model capability qualification for hosted v6 routes, so a
  known model window can tighten admission instead of a guessed floor.
