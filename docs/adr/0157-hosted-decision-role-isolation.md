# ADR 0157. Inspect independent hosted Decision routing before enabling it

Status: Proposed

Date: 2026-12-22

Decision owner: ReviewSensei maintainers

Issue: [#821](https://github.com/malsabbagh/review-sensei/issues/821)

## Context

Core role routing can select independent providers. The hosted v6 review job
receives one provider key. Sending both keys to that job would expose each
stage to credentials intended for the other. A standalone adapter proves
neither hosted isolation nor permission to send data to a second provider.

## Decision

Keep mixed-origin execution disabled. A separate offline command can inspect
the [synthetic route matrix](../validation/hosted-decision-roles.md). It binds
the exact trusted policy bytes and each selected role before any credential
lookup. Mixed routing returns a hold. Inspection cannot create grants, start a
run, write workflow outputs or alter the ordinary hosted admission decision.

The existing workflow planner can select a credential **name** without reading
a credential value. Its normal path still checks same-origin Decision routing,
including explicit credential equality. The existing GitHub token and App
permission matrix remains unchanged. Provider references are separate from
GitHub authority.

## Scope

Only hosted Ollama Cloud Review paired with OpenRouter Decision is proposed
for later qualification. Shared Ollama Cloud and disabled Decision are the
rollback controls. This decision grants no new workflow permission, provider
access, Code operation, approval or publication authority. It leaves local
routing and existing same-origin options intact.

## Consequences

The operator can identify the two proposed origins, models and secret names
without exposing either key. Missing, stale, extra or swapped stage references
must hold before inference. A digest identifies bytes. The future host must
authenticate every stage assignment independently and verify availability
before spending the first call. Separate jobs require explicit consent for
the second destination and the data it receives.

## Alternatives considered

Sharing the Review credential across origins breaks the existing trust
boundary. Falling back to Review or disabling a required Decision would hide
an incomplete review and change cost attribution. Passing both credentials
into one job would leave isolation dependent on process behavior.

## Validation

The [offline exercise](../validation/hosted-decision-roles.md) runs both
installed entrypoints, checks the ordinary hosted refusal, and drives the
real adapters with synthetic responses. It covers stale policy, absent or
swapped references, payloads, timeouts, charged attempts and rollback. No live
provider or GitHub Actions canary has been qualified.

## Rollout and rollback

Ship only the offline inspector. Keep the existing caller, reusable workflow
and same-origin gate. A separately authorized live trial would require isolated
jobs and a separately reviewed workflow change. Restore the previously
approved shared-provider policy to roll back. Disabling Decision requires an
explicit policy decision. Retain all prior holds, usage and partial results.

## Follow-up work

Obtain authorization for the precise caller, runner, packages, destinations,
data and grants. Demonstrate isolation, cross-job recovery and rollback on
those immutable versions. Record the live evidence before advertising support.
