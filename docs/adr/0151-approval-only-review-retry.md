# ADR 0151: Retry an approved review without rerunning inference

Status: Proposed

Date: 2026-12-15

Decision owner: ReviewSensei maintainers

Related issue: Maintainer request following [PR #747](https://github.com/malsabbagh/review-sensei/pull/747)

[PR #909](https://github.com/malsabbagh/review-sensei/pull/909) extends recovery to downstream callers.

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

## Same-repository PR bases (2026-12-23)

Stacked PRs can receive a valid approval while their parent is still open.
Keep the Actions writer on trusted `main` and bind the PR's target branch
by both name and commit. Compare those fields across the listener, review
run, App check and live PR. The pinned runner also checks the original
event's `GITHUB_BASE_REF`. Branch names are data only. Caller files at both
commits must still match the trusted caller.

Require one review run for that PR, head and base. Ignore a completed run
on a different base of the same PR or a first-attempt caller proven to have
skipped every step. Recheck before dispatch and on attempt two. Picking the
latest failure could otherwise hide a competing review or a successful run.

The v1 marker predates this support. For a non-main target, compare the
verifier in the original verified tag's commit with the trusted verifier
before requesting a rerun. This preserves the reusable workflow and consumer
contracts. A verifier change can temporarily hold these retries until signed
v6 catches up. Jobs pinned to a different verifier remain ineligible on
non-main bases. Exercise stacked and release branches, same-commit retargets,
old verifiers and competing runs offline. Use the signed rollout and rollback
above, then observe the first eligible stacked retry.

## Downstream extension: approval-only execution, unchanged callers

A later maintainer command can publish an approval in the existing shared
workflow even though the installed consumer has no native-review event
subscription. The existing shared hosted CLI handles its successful approval
receipt and branches before acquiring a lease on a retry. Neither the consumer
caller nor the reusable YAML or its permissions changes. Before any action, validate the real repository ID,
default branch and canonical workflow ID; immutable caller bytes in the base
and head; signed central channel; one first attempt with precisely the two
expected jobs; ReviewSensei's unique successful native App check; and the
latest non-dismissed native App approval on that exact open PR, head and
base. The approval must postdate the original isolated failure. The frozen CLI
records its repository, PR, head, base, run and attempt in its serialized final
outcome. For a deferred verdict, require a released lease and receipted
publication with the specific unverified-verdict diagnostic.

### Downstream provider failures

Ignore a skipped caller only after proving its sole first-attempt job ran
zero steps on the exact PR and revisions. Repeat this check on retry.
Treat an enrolled direct, partial or unverified provider failure as
unresolved until a later full rescan publishes a complete verdict. Preserve the original
failure and usage records. A settled full rescan records its own signed
scope, full-rescan flag, check ID and approval ID in its terminal outcome.
There is no verified remaining caller request allowance after publication.
The command performs zero recovery reads and gives no retry instruction.
Only after both workflows finish can the inspector and retry bind the
intent to a unique original run and independently confirm its job by ID.
Conflicting records, an ordinary command scope alone or missing job
identity cannot establish eligibility.

The read-only inspector and attempt two independently require a unique
successful signed rescan on the trusted base, a newer settled generation
and lease epoch for the same slot, a matching publication receipt, and
the current designated App approval and successful original check. Bind
the repository, PR, head, base, run and job IDs. Read the original failure
and up to four signed command jobs whose review steps could have produced
that approval. Read GitHub's first-attempt archives one at a time in
memory, opening only the review step identified by the job inventory.
Limit the archive and expanded step to 16 MiB each and the terminal
record to 16 KiB. Reject missing evidence before any
new lease, provider call or publication. Older provider failures stay
ineligible even after a channel update. This adds no automatic restart
or new permission.

An explicitly chosen human retry authenticates its own run and first
attempt before classification. Only approval recovery requires a unique
PR run. Read each candidate's first attempt independently of later reruns.
A queued command can predate a failure. Order a provider rescan and its
approval after the original failed review step, even if the original job
was still uploading diagnostics. Bind only after confirming the completed
job and its isolated failure. Require a positive live check ID throughout.
If a change request shares the approval timestamp, require its exact
publication receipt on that check with a strictly earlier generation
and lease epoch. A tied dismissal cannot be disambiguated this way.
An earlier approving command also requires its own live comment and
distinct approval within its review step. Verify the publication order,
then reread every relied-on review by ID under the shared review deadline.
After the selected approval lookup, finish the live workflow, PR and App
check reads before rechecking the relied-on reviews. Include earlier approvals
and tied change requests on previous pages. Recheck the selected approval
by ID regardless of page. Use the last page allowance to check the first
position beyond the verified history for a new submission. This brackets
the closing checks without another search or a longer deadline.
Compare both filtered command listings against their initial identities,
attempts and intervals at each closing check after the archive downloads.
Require the authenticated retry attempt in the closing inventory and
recheck its triggering actor by ID, login and type.
Recheck the workflow inventory, PR, App check and end of the review
history after reading the command receipts' review IDs and again after
the selected approval lookup. Finish the independent original job lookup
within workflow discovery before reading command archives. Share one
request counter across all searches, final checks and log downloads,
including redirects and the whole-job fallback. Cap the inspector at 512.
On retry, reserve both event reads including transient attempts within
the trusted request limit before allocating the verifier's share. On
an ordinary human retry, carry forward the remaining allowance for
event checks, both GitHub transports and coordinator exchanges. Count
the OIDC request and Worker request before dispatch and reserve a release
when acquiring a writer lease. Local inspection requires the same
bounded transport and stops without an environment credential. The log downloader
uses a single API request and one credential-free storage request.
Reject further redirects and failed responses without retrying. Installed
metadata reads allow a single request with no redirect. Limit each
metadata response to 16 MiB in the downloader and the receiving pipe.
Require successful exit before JSON decoding. Compare the complete
publication marker by digest during review rechecks without storing bodies.
Compare the live marker with the digest that the signed command derives
from its delivery receipt. A missing digest or an incorrect marker cannot
establish a rescan publication, even on the first read.
Any exhausted allowance stops recovery. Stop if multiple
native approvals share the latest timestamp. The signed command attests
only to its own intent. It cannot supply the original job ID as proof.
Only attempt one can prove publication. Check each later attempt against
the same approval time and reject a competing or unverifiable writer.
Exclude a verified empty attempt or a skipped zero-step caller. For an
overlapping attempt with a reusable job, verify the signed workflow and
its complete job layout before excluding skipped or nonoverlapping steps.
Require one matching receipt and a complete listing
of at most 100 runs created by the approval time on the exact base and
default branch. Recheck the first attempt's branch independently. A
settled command from the signed runner can identify another PR even if
it had no failed job to recover. This scope can only exclude unrelated
publications. Recovery still requires the original run and job binding
and the current App approval. Only a different PR may identify its own
base through its command scope. If both records are present they must agree.
The signed runner separately identifies policy skips and read-only
analysis without publication. These can only exclude a candidate. A
whole-job log cannot prove which step emitted a successful receipt.
Offline qualification follows one failed provider call and
one full rescan through the same coordinator and App check, then verifies
the retry without a new lease or model call.

### Historical deferred verdicts

For a pre-marker job, a single explicitly supported immutable runner version
can be recognized from its original signed tag, exact steps and final
structured diagnostic: the [annotated v6 object](https://api.github.com/repos/malsabbagh/review-sensei/git/tags/99d9e45da7b8d0558bb60c5a79711f1c1b2d70b9)
peels to [the qualified runner](https://github.com/malsabbagh/review-sensei/commit/64a44a7e185f66177e58b7f0e1f06b06a27c03c2). An unknown tag object is not
interchangeable with that original evidence. Read only the named failed job's bounded log; do not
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
