# ADR 0169 — Resolve explicit inference routes before dispatch

- Status: Proposed
- Date: 2026-12-27
- Reviewers: ReviewSensei maintainers and Sensei CLI contract owners
- Related issue: [#42](https://github.com/malsabbagh/review-sensei/issues/42) established provider profiles and per-stage conformance.
- PR: [#910](https://github.com/malsabbagh/review-sensei/pull/910)

## Context

[ADR 0041](archive/0041-production-provider-adapters-and-per-stage-profiles.md)
describes a provider-neutral engine and named profiles. The CLI also needs a
shared way to choose a model across Sensei tools. An adapter default can send
a request to a destination the operator never selected. A model change can
also leave options that only the previous model understood.

## Decision

Resolve an explicit provider and model for each enabled inference stage
before dispatch. An invocation takes precedence over the process environment,
then repository `.sensei.yml`, then native Review configuration. Within each
shared source, prefer the stage, then the Review tool, then the global
default. Ignore blank environment values. Require compatible selections when
fields come from different layers. A missing route or an unsupported pair
returns a typed error before inference.

Match custom discovery routes to registered stage IDs. Reject unknown IDs,
duplicates and collisions after environment-key normalization. A route cannot
register a stage, enable Decision or authorize egress. An existing profile
constrains the adapter, endpoint and permitted model. Its allowed model cannot
fill an absent selection.

Use the [packaged capability manifest](../../src/review_sensei/schemas/llm-adapter-capabilities-v1.json)
to validate optional reasoning for the exact adapter protocol and model.
Omission and explicit suppression have different wire behavior. Discard
options tied to a displaced provider or model. Reject conflicting portable
and native options. Keep provider-specific serialization in the adapter.

For local Review, preserve the selected provider name all the way through
request encoding. The `openai` selector admits only the first-party Chat
Completions endpoint. The `openai-compatible` selector retains its original
first-party default and its explicit custom endpoint option. Both use the
same capability evidence at the first-party endpoint. Neither selector can
inherit native options bound to the other.

In hosted v6, require the trusted policy to bind every custom Chat service
to an explicit HTTPS URL and the dedicated `OPENAI_COMPATIBLE_API_KEY`
reference. The managed caller retains its existing three mappings. A custom
caller must opt into the gateway separately. Keep the first-party key on the
first-party endpoint for both selectors. An endpoint override cannot grant
access to another origin. Native OpenAI Decision keeps its own protocol
and requires a separately enabled same-origin policy.

Reject explicit incomplete, filtered, refused or ambiguous Chat generations
before interpreting findings. Both hosted Chat selectors require HTTP 200,
a complete HTTP body, an assistant message, an explicit normal stop, an
exact match to the requested model and bounded integer usage. Totals must
agree and the completion must leave at least one token for text after
accounting for reasoning, rejected predictions and audio. Completions
must stay within the transmitted limit, if specified. This can withhold
approvals on aliases that return a different model identifier.
Hosted text reviews reject malformed refusal and tool-call fields even
when the response would otherwise contain no findings. Local compatibility
mode still permits omitted metadata. Reject streaming fragments even when
they also contain a full assistant message. For hosted Chat, only a verified
first-party HTTP 429 qualifies as a pre-execution HTTP rejection. Retain
output reservations after redirects, other errors and all gateway errors.
Emit only fixed categories, known protocol values and bounded counters.

## Scope

The [local CLI contract](../explicit-llm-routing.md) covers discovery,
enabled local Decision, live evaluation and opt-in semantic architecture
audit. Each operation retains its own admission rules. Offline configuration
previews, explicit fixtures and retained verification require no live
inference. A route override cannot change an admitted transaction or
recovery identity.

The [hosted source workflow](../explicit-llm-routing.md#hosted-v6-candidate)
reads policy, shared routes and stage registrations from the same trusted
revision. Its planner and runner resolve the same named caller variables
and bounded stage map. They bind the admitted roles and their options to
the plan and replay identity. A mismatch stops execution. The Decision
protocol and existing origin and credential constraints remain in force.
See [data handling](../data-handling.md#hosted-routing-inputs) for the
boundary between route settings and credential values.

## Consequences

Operators who relied on implicit inference defaults must supply a route.
An offline explanation identifies the selected model and the sources of
effective or discarded options. A new model can gain an optional capability
through reviewed declarative evidence and wire tests. A new protocol still
needs an adapter.

## Alternatives considered

- An executable model list would couple CLI releases to normal model selection
  and would give a listing more authority than its evidence supports.
- Blindly merging route fields would allow an incompatible model or reasoning
  option to follow a provider change.
- Inferring active stages from routing keys would change the work requested
  by the operator.

## Validation

Run the common route and wire vectors, CLI configuration and registered-stage
tests, mock adapter contracts and installed-wheel probes. Exercise missing
routes, unsupported options and disabled roles with zero model calls. Reopen
a completed result with a changed environment and verify that replay retains
its original identity.
Compare a complete and a truncated response containing the same empty
findings. Check that only the complete case can pass review. Verify that a
changed gateway, missing credential or stale digest cannot send a request.

## Rollout and rollback

Declare the intended route in YAML before upgrading. Preview it with
`review-sensei config show --explain` and `review-sensei config validate`
using the same stage directories and profile as review. If rollback is
necessary, restore the previous CLI and matching native configuration
together. Keep existing receipts and budget holds intact.

The signed `@v6` channel retains its own workflow and package pins. The
source change alone cannot enable these routes for existing consumers.
A hosted rollout or rollback must use a matching workflow and wheels.
Before rolling back an operator-managed gateway, stop new work on that
route, settle active reviews and remove the gateway mapping. Restore the
previous approved caller and policy together. Never repurpose a first-party
key as the gateway credential.

## Follow-up work

Require separate evidence for each additional protocol, execution role and
recovery format before allowing new options there. Track live adapter
qualification independently of deterministic tests.
