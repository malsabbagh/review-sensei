# ADR 0173 — Pinned DeepSeek categorical Decision

- Status: Superseded
- Superseded by [ADR 0174](0174-configurable-ollama-cli-routing.md).
- Date: 2026-12-29
- Reviewers: ReviewSensei maintainers
- Related issue: [#931](https://github.com/malsabbagh/review-sensei/issues/931)

## Context

The exact Ollama Cloud DeepSeek Flash revision works for primary review, but
was excluded from the named deep-verification profile. The Cloud System One
adapter has a distinct native probability contract. Treating generative text
as that protocol would misrepresent its output and could silently select a
different model.

## Decision

Add `deepseek-v4.1-flash:1214` as an explicit second run-level revision of
`deep-verification`, with the original alias and budgets intact. The pinned
standalone profile requires an explicitly configured `cloud-ollama-deepseek-choice`
Decision on the same pinned model. It cannot enable a role, switch providers,
reuse a System One grant, or inherit a Chat effort setting.

The categorical adapter uses authenticated Ollama Cloud generate, bounds each
call through the existing Decision executor, and records the requested adapter,
provider-reported pinned model and token counters. It requires a complete reply
and a strict closed-choice inventory. No probability or confidence is derived.
It keeps normal independent verification and retained blocking evidence.
Malformed, wrong-model, truncated or unsupported output fails closed.
Credential/endpoint and provider scopes remain explicit.

## Scope

The existing receipt schema already supports categorical answers and unknown
probabilities. Role/model identities remain part of the existing admission
and replay binding. No existing receipt changes shape or authority. Hosted V6
and shadow explicitly reject this new role until separately qualified.

## Consequences

The explicit profile pin is now runnable with separately authorized Ollama
Cloud credentials. It can hold on normal provider or verification failures.
It does not widen GitHub Action support or imply model availability guarantees.

## Alternatives considered

Using System One would require a different confirmed model and protocol.
Assigning arbitrary probabilities to generative answers would conflate distinct
evidence. Admitting all suffixes would compromise exact revision binding.

## Validation

Exercise the installed CLI with exact config, a synthetic defective and
equivalent clean diff, and inspect coverage, requested/observed revisions,
closed-choice inventory, independent verification and model call counts.
Offline tests exercise wrong, incomplete and missing choices, unsupported
host scope, disabled or mismatched roles, and existing recovery. A named
candidate can be previewed offline but does not imply a deployed capability.

## Rollout and rollback

Roll out as an opt-in standalone candidate only. Rollback by selecting the previous explicit route and matching CLI together;
do not change stored receipts to force a replay.

## Follow-up work

Independently qualify the hosted transport, exact recovery proof and operational
policy before lifting the hosted restriction. No rollout is part of this ADR.
