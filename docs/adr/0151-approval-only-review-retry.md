# ADR 0151: Retry an approved review without rerunning inference

Status: Proposed

Date: 2026-12-15

Decision owner: ReviewSensei maintainers

Related issue: Maintainer request following [PR #747](https://github.com/malsabbagh/review-sensei/pull/747)

## Context

When a disposition clears the last finding, the App can approve a commit
after its Actions review job has failed. A separate green listener does not
give the original run a successful attempt. Retrying ordinary review can
repeat provider calls and publication.

## Decision and scope

Keep the approval listener read-only. Only in the source repository, let a
default-branch `workflow_run` job use `actions: write` to request one
[job-specific rerun](https://docs.github.com/en/rest/actions/workflow-runs#re-run-a-job-from-a-workflow-run).
The request job takes no PR code, workflow artifacts or caches as executable
input. It checks the listener identity, canonical caller bytes, verified v6
tag, original PR/base/head, sole matching run and isolated failed review step.
The original first attempt must have recorded the v1 retry marker.

Both sides verify the latest exact-head native App approval after the failure
and a unique successful App check. On the second attempt, only the Actions
bot can select the approval-only path. It uses the original reusable
workflow's verifier and skips policy, installation, provider, publication and
artifact steps. An unconfirmed retry fails instead of starting inference.
A confirmed human retry retains normal recovery. No consumer installation,
review authority, App permission, tag, or branch rule changes.

## Consequences and alternatives

GitHub preserves attempt one. A retry is not a rewrite or a new App verdict.
We reject ambiguous associations rather than guessing which job to rerun.
We cannot retrofit previous jobs: [a specific job rerun reuses its original
workflow revision](https://docs.github.com/en/actions/reference/workflows-and-actions/reusing-workflow-configurations#behavior-of-reusable-workflows-when-re-running-jobs).
A synthetic check or privileged PR listener would obscure the real job or
expose unnecessary authority.

## Validation, rollout and rollback

Test the two entry points with offline API fixtures, including duplicate
delivery, stale base/head, ambiguous checks, dismissal, caller drift, old
snapshots and API errors. Verify the reusable workflow and caller contracts.
Land the default-branch listener and retry workflow, then promote the
compatible reusable workflow through the normal signed v6 process. Disable
the retry workflow to stop new requests; the read-only listener still works.

## Follow-up work

Canary one eligible failure followed by an App approval. Confirm the Actions
token can request a retry, GitHub reports the expected triggering actor,
attempt two succeeds under the original run ID with provider steps skipped,
and no third attempt starts. Keep the App check and normal CI authoritative.
