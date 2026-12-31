# ADR 0178 — Verify final outbound data with an optional local privacy adapter

- Status: Proposed
- Date: 2026-12-31
- Reviewers: ReviewSensei maintainers
- Issue: [#940](https://github.com/malsabbagh/review-sensei/issues/940)

## Context

[ADR 0165](0165-local-model-bound-sanitization.md) applies product-owned
sanitization to review and Decision inputs. Provider encoding can also add
route metadata, headers and nested JSON. A host that selects stronger filtering
needs to verify the final body and each exported result.

## Decision

A host can wrap one job in
`review_sensei.outbound_privacy.outbound_privacy_scope` with a context-managed
local adapter, a clean-verification callback, an immutable policy, exact
destinations and a live grant check. The product never discovers or imports an
adapter by itself. The native sanitizer runs before an optional projection.
Only declared content cells may change. Native policy, destination, model,
wire controls, question identities and original evidence retain their existing
authority. The request packer binds both the original and projected bytes and
charges the projected wire size. The HTTP adapter checks it after request
assembly, immediately before the built-in opener. Injected openers are opaque
callbacks and are refused in a privacy scope. The verifier receives JSON and
non-authentication headers. Credentials remain on the existing native route.

Provider responses and opted-in reports and handoffs are screened separately.
A refusal discards the outward projection and uses a fixed diagnostic. Request
response caches are bypassed in a privacy scope because their keys carry no
task privacy identity. The product retains no additional durable data or
pseudonym map.

## Scope and consequences

Built-in HTTP text review and Decision adapters can carry this proof, including
retry and verification attempts. Hosted fresh analysis and mention analysis
can use it in memory. The final hosted writer, opaque callbacks, native CLI
providers, and unverified CLI persistence and workspace routes refuse when a
scope is active. The [route inventory](../data-handling.md#optional-final-outbound-verification)
lists the supported sinks. Existing workspace v1 contracts are unaffected.

## Alternatives considered

Early prompt filtering alone cannot attest to the assembled wire request.
A transport proxy would require a new credential boundary and would lack the
native request shape and budget. An opt-in in-process guard uses the existing
admission and HTTP adapter boundaries.

## Validation

`tests/core/test_sensei_core_3.py` uses offline transit and export doubles.
It checks native refusal, scoped pseudonyms, post-filter byte accounting,
recognizer failure, revoked grants, opaque attachments and HTTP object
mutation. Native sanitization, usage, architecture audit and workspace suites
exercise the existing product behavior.

## Rollout and rollback

Hosts explicitly wrap each new job. To disable the integration, omit the scope
when starting subsequent jobs. An active job keeps its session and policy.
Revoking its grant stops subsequent sends.

## Follow-up

Qualify a selected installed adapter and independently prove visible working
directory, attachments and tool contents before enabling native subprocess
routes. Extend an immutable, verified projection to hosted publication and
durable replay before offering those routes under this scope.
