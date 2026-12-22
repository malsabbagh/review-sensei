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


## Downstream extension: approval-only execution, unchanged callers

A later maintainer command can publish an approval in the existing shared
workflow even though the installed consumer has no native-review event
subscription. Hook its successful approval receipt, not a second listener in
every repository. Before any action, validate the real repository ID,
default branch and canonical workflow ID; immutable caller bytes in the base
and head; signed central channel; one first attempt with precisely the two
expected jobs; ReviewSensei's unique successful native App check; and the
latest non-dismissed native App approval on that exact open PR, head and
base. The approval must postdate the original isolated failure. The new retry
marker distinguishes a missing published verdict from an infrastructure or
provider error; no passing check is manufactured.

For a pre-marker job, a single explicitly supported immutable runner version
can be recognized from its original signed tag, exact steps and final
structured diagnostic. Read only the named failed job's bounded log; do not
retain or emit log bytes. Job-specific reruns stick to the old code. An
explicit *rerun-all* on a moving qualified tag can use the new verifier
instead, preserving the run ID. Source repo retry behavior is unchanged.
Even a successful dry run does not prove that GitHub has run a new attempt.

### Separate authorization for an unattended restart

The GitHub App's Checks permission lets it update its **own** check, not an
Actions job. The original consumer token is also read-only for Actions. For
an unattended retry without updating consumer YAML, a separately reviewed
broker operation would need an operator-approved Actions:write App grant and
acceptance by existing installations. That GitHub permission is broader than
rerunning one job. Keep it opt-in per installation; never mint an Actions-write
token to a workflow caller. The broker should accept only an authentic, already
published approval receipt, independently revalidate the binding and a uniquely
eligible first-attempt job, reserve the exact action once, dispatch that job
only, and verify the completed new attempt. An ambiguous dispatch must be
read back, not repeated. No registration, subscription, rollout or permission
is changed here.
