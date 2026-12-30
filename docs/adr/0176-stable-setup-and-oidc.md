# ADR 0176 — Stable App setup and signed run identity

- Status: Proposed
- Date: 2026-12-30
- Reviewers: ReviewSensei maintainers
- Related issue: [#64](https://github.com/malsabbagh/review-sensei/issues/64) (original Worker setup)
- PR: [#943](https://github.com/malsabbagh/review-sensei/pull/943)

## Context

A change to the development workflow blocked production installations. The
Worker compared `v6` to a bundled workflow digest before selecting
`v6-stable`. Resolving a moving tag again during authorization could also
interrupt a run that started before promotion.

## Decision and scope

The GitHub App renders `review-sensei-v6.yml@v6-stable` from a bundled
template for new installations, including newly added repositories. Check
for open predecessor proposals targeting the default branch, including
setup-v3 and setup-v4, even after the branch advances. Incompatible
explicit coordinator pins require a draft until the operator aligns
them. The proposed workflow stays on stable. Ordinary setup never replaces
an existing caller. A read-only starter does not establish that prior
writers have drained. Require verified enrollment for managed v5
replacement and a manual cutover for other legacy callers.
In optional receipt mode, only a verified installation selection can propose setup.
The proposal stays in draft pending operator confirmation of the release pin.
Keep existing source and stable callers installed. Leave custom callers and
runner choices for manual migration. Release CI owns compatibility, signed
promotion and package qualification. The standalone migration CLI keeps its
own validation.

Verify the GitHub Actions OIDC signature, issuer, audience and time window.
Match the signed `job_workflow_ref` against the allowed workflow paths and
channels. Use `job_workflow_sha` as the run identity. Preserve explicit
commit pins, installation and repository checks, PR scope, writer fences
and grant expiry. Verify session grants against the original authenticated
attestation. Neither the installer nor runtime resolves a live release tag.

Old receipt-gated activations retain their exact `v6` message and pinned
identity. New receipts additionally bind `v6-stable`. The optional enrollment
policy holds new enrollment until the operator supplies a `stable_release`
object with `source_sha` and `tag_object`. The stable receipt authenticates
the App, cutover time, installation, repository and channel. Rotating this
runtime pin keeps receipts and v5 writer fences intact. Enrolled stable
runs require the current stable pin. The separate `V6_STABLE_ENABLED`
switch has been removed so `@v6-stable` is always admitted in standard GA
mode (`V6_WORKFLOW_TAG=v6` without pilot, pin, or enrollment overrides).
Ordinary installs use no receipt or release pin.

Reserve PR creation for the delivery that created the ref in both ordinary
setup and enrollment. Require operator recovery for an orphaned branch.
Ordinary setup and stable enrollment share one create-only branch per
repository and installation (`review-sensei/setup-v6-<installation>-stable`)
across all default-branch revisions so overlapping deliveries across a mode
switch cannot open two proposals. Respect closed proposals across both modes
and prior branch names.
An orphaned legacy source ref cannot block the independent stable ref. A stale
stable ref stays held for operator recovery. Never move it automatically.

This decision amends [ADR 0148](0148-v6-stable-release-channel.md) to allow
draft staging after the first signed promotion and before general activation.
Enrolled proposals stay in draft pending operator confirmation of the
release pin, and ordinary installs open in draft whenever the coordinator
configuration would reject `@v6-stable` for that repository (conflicting
explicit workflow pins, unset or non-`v6` `V6_WORKFLOW_TAG`,
`V6_PILOT_REPOSITORIES`, or `V6_ROLLBACK_REPOSITORIES` holds). A successful
deployment preflight alone does not authorize activation.

## Consequences and alternatives

A tag move alone cannot revoke a previously issued grant or exclude a rerun
using an earlier workflow revision with fresh signed claims. Keep release tags
protected. Operators can withdraw individual legacy workflow SHAs from
exchanges and grant verification with `REVOKED_LEGACY_WORKFLOW_SHAS`.
Use `REVOKED_V6_WORKFLOW_SHAS` across v6 admission paths. A stable
admission hold blocks ordinary and enrolled stable requests, including
settlement, but leaves legacy and source exchanges unchanged. For a
planned rollback, block new acquisitions per repository first. Keep the
original workflow authorized for release and reconciliation until every
lease is idle and all pending writes have a confirmed outcome. Neither
a hold nor SHA withdrawal revokes issued installation tokens. Require
revocation or expiry evidence before treating writers as stopped. If
emergency withdrawal blocks settlement, keep the hold and reconcile
outstanding writes independently.
A local workflow checksum would couple deployments to releases again.
Resolving only the chosen tag would still interrupt in-flight runs.

## Validation

Exercise fresh installs and additions with offline tag resolvers, existing
callers, receipt isolation, explicit pins, malformed claims, grant tampering,
and concurrent workflow revisions on both channels.

## Rollout and rollback

The first signed stable promotion must precede publication of this Worker,
including draft-only operation. Because removing `V6_STABLE_ENABLED` makes
deployment in GA mode activate both ordinary and receipt-enrolled
`@v6-stable` admission even if `V6_STABLE_ENABLED=false` was set, verify
both exact-head post-promotion canaries on the prior Worker before
deploying this release. Note that the remaining controls are not
interchangeable: `V6_ROLLBACK_REPOSITORIES` blocks only new acquisitions
for listed repositories (not future installs or settlement),
`REVOKED_V6_WORKFLOW_SHAS` withdraws only listed revisions, and
`BROKER_ADMISSION_MODE` is the global Worker hold. If you still need a
blanket hold, verify `BROKER_ADMISSION_MODE` or defer deployment. An
absent stable ref holds publication.
Use the Worker package deployment command to check the bundled caller
against the current signed stable workflow before publishing the Worker.
Preserve production bindings and operator holds. Review historical v4 and
v5 revisions and configure withdrawals before deploying. Hold rollout if
the trusted revision history is incomplete. Before rotating an explicit
enrollment pin, block new acquisitions with `V6_ROLLBACK_REPOSITORIES` and
drain all affected leases through reconciliation under the original pin.
See the [operator procedure](../../deploy/cloudflare/README.md). Verify a new setup PR
and a review through the stable channel before broad rollout. For a
[planned Worker rollback](../../deploy/cloudflare/README.md#planned-worker-rollback),
block new acquisitions with `V6_ROLLBACK_REPOSITORIES`, drain existing
writers, and verify the restored Worker and repository holds before
reopening traffic. Reconcile any new stable receipts before reverting to
a version that only recognizes legacy receipts. A rollback does not undo
setup PRs.

## Follow-up

Keep both channels in the release compatibility matrix and exercise a tag
promotion with an active review during release qualification.
