# ADR 0156 — Authorize the selected coding profile independently

Status: Proposed

Date: 2026-12-22

Decision owner: ReviewSensei and CodeSensei maintainers

Issue: [#818](https://github.com/malsabbagh/review-sensei/issues/818)

## Context

Review and Decision already share a profile when requested. A coding
harness needs its own model, context, installed runtime and account.
An available executable cannot establish an inference destination or
permission to send a particular repository there.

## Decision

Keep Code optional. Use [the existing routing block](../review-decisions.md#optional-code-routing)
and request the [installed capability document](../../src/review_sensei/schemas/autofix-capabilities.schema.json)
only on the explicit autofix path. Match an explicit override, the existing
Code default, the selected common provider or the sole configured profile,
in that order. An unavailable selection stops resolution. Never treat a
parser default as proof of support. A model-only override constrains the
selected profile and cannot reselect the provider.

ReviewSensei trusts the qualified installation of CodeSensei to report
its configuration digest. The public profile omits private settings, so
ReviewSensei compares that digest with the operator's enrollment. It
cannot reconstruct the digest or attest which model ran from this listing.

The operator must enroll the advertised context exactly. For remote
inference, both `native-only` and `include` also require permission to send
source. Choosing `include` leaves the enrolled PR file list unchanged.
The operator must verify how the installed harness handles its own context
before qualifying the route.

An operator outside the checkout binds each qualified runtime to its exact
configuration digest, transport, execution and inference location, context,
authentication mechanism, profile limits, source egress and expiry. The
operator must separately establish current account availability. The
configuration document cannot declare qualification. Unknown endpoints
and unqualified runtime combinations stay unavailable. A fixture route
has a separate synthetic identity and cannot establish live qualification.

## Scope

Apply this decision to the optional coding role and its operator preflight.
Keep existing Review and Decision routing and the Code default intact.

## Consequences

Ordinary review keeps its existing credential selection. Code cannot inherit
a Review token. The reported model, observed usage, effective effort and
independently verified identity remain separate. Missing observations and
costs stay unknown. Changing the configured model requires matching
CodeSensei configuration and renewed qualification. A hold preserves the
original identity and charge.

## Rollout and rollback

Start with a pinned pair in a private synthetic environment.
Disable the integration to stop new work. Preserve outstanding operator
records, capabilities and receipts for reconciliation. No new hosted grant,
package dependency or cross-provider key forwarding is included.

## Alternatives considered

Using the Review model as a coding default would bypass the harness's
qualified model. Trying all installed harnesses would give availability
precedence over owner intent. Both choices make recovery ambiguous.

## Validation

Run the [selection tests](../../tests/core/test_autofix_routing.py) and
[installed preview check](../autofix-preview.md#reproduce-the-synthetic-check).
Exercise unavailable providers, partial overrides, ambiguous configuration,
a denied origin and a changed grant without a second dispatch.

## Follow-up work

Each live provider needs its own independently approved profile and
evidence of the actual account and context before enabling that route.
