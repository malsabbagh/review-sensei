# ADR 0175 — Standalone native CLI review transport

- Status: Proposed
- Date: 2026-12-29
- Reviewers: ReviewSensei maintainers
- Related issue: [#930](https://github.com/malsabbagh/review-sensei/issues/930)

## Context

The core review engine can address HTTP APIs but does not provide an explicit
first-class route for the user's native CLI model harnesses. Treating an agent
shell as an API endpoint or accepting its promised outcome would weaken the
existing review and accounting contracts.

## Decision

Reuse the existing `ReviewProvider` request/response and metering seams with an
operator-bound native executable/version/tokenless credential route. Use the
declared native flags, a bounded one-turn subprocess and a strict terminal
text parser. Keep normalized answers subject to the same independent
finding/coverage validator. Report a requested model separately from
provider-attested identity; a subprocess launch is not proof of measured
upstream requests or charges. Do not retry opaque failed launches.

## Scope

POSIX standalone primary/discovery and primary-provider verification only,
with no cross-adapter role escalation or native Decision transport. Hosted
V6 and unsupported stages remain explicitly refused. Gemini CLI remains held
until its executed stream can attest the completed primary model. Keep native
credential scope distinct from HTTP endpoints; do not invent a protocol
or bypass the operator's login and organizational boundary.

## Consequences

Established local checkpoints use the existing provider identity field with
an opaque native binding rather than a network URL; the old schema is
unchanged. Native routes require operator provisioning and separate live
qualification. They cannot masquerade as a ready native API key route.

## Alternatives considered

A generic shell command or fallback would give untrusted configuration control
over launch or external destination. A second review-result schema would
duplicate validation. Existing HTTP APIs are unchanged and remain selectable.

## Validation

Use installed counted fixtures for enabled native streams, exact argument
construction and a valid review. Test held routes with no-launch and parser
fixtures. Reject missing versions/models, wrong hashes,
unexpected tool activity, invalid results, process exit, timeout, output
overflow, cross-role egress and unsupported hosted use. Prove two cold
replays add no new launches, and absence of observed identity stays unknown.

## Rollout and rollback

Opt in on a tested non-production account with an operator-qualified isolated
profile. No existing default changes. Roll back by stopping the new
standalone native use and selecting a previously supported route with a fresh
transaction, not by resetting receipts.

## Follow-up work

Independently qualify installed vendor versions, isolated account context and
provider usage evidence before making live or hosted commitments. Keep
security-specific evaluation in the authorized Daybreak workflow.
