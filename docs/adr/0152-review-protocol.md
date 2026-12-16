# ADR 0152: Bind Review projections to original native evidence

Status: Proposed

Date: 2026-12-16

Decision owner: ReviewSensei maintainers

Related issue: [Review #681](https://github.com/malsabbagh/review-sensei/issues/681)

## Context

Manager runs a review once. Code must be able to inspect its result without
rerunning it. An exit-zero advisory, missing verdict or partial inventory
cannot be treated as proof of a clean independent review.

## Decision and scope

Publish two [closed projections](../protocol/review/v1/) for the qualified
0.9.4 producer, with native bytes retained by digest and a source-only
reference checker. The trusted admission binds one request and candidate.
A separate trusted runner observation binds one response. Keep those pins
outside the packet and check the exact installed archive before replay.
Qualification fixtures have no authority. No new package API, hosted
publication, dispatch, approval, QA verdict or live settlement is introduced.

## Consequences and alternatives

The extra native files and verifier inputs must be stored privately. Digesting
a normalized result alone would lose byte identity. Extending the closed
native CLI JSON directly would break existing readers. A fresh review on
import would duplicate inference and could conceal a lost observation.
Unrepresentable or uncertain evidence therefore holds.

## Validation

Check the Draft 2020-12 schemas, clean and advisory vectors, installed
payload drift, authentic native verifier decisions, exact coverage, byte
substitution, partial or missing results and replay. Compare the same
catalog with an independent consumer. No network is needed for replay.

## Rollout and rollback

Pin this catalog in consumers only after independent qualification. Stop
admitting new projections on mismatch and keep retained originals for
inspection. Do not repurpose a fixture, relax a gate or retry a review.

## Follow-up work

Manager owns trusted dispatch and the joint catalog. Code owns read-only
import. Review #682 and Manager #10 separately prove a live CLI and App
review on one frozen change.
