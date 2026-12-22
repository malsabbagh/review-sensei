# v6 onboarding and v5 migration

**Which route is this?** This runbook is for the optional, receipt-gated rollout
using `V6_NEW_INSTALL_ONBOARDING`. For the standard installer with
`V6_WORKFLOW_TAG=v6` and no receipt/allowlist policy, the App proposes an
official caller with no enrollment header. Follow [First review on
GitHub](installation.md#first-review-on-github); there is no activation record
or one-hour drain to create. Both routes still verify the installed repository,
eligible pull request and pinned workflow before granting coordinator access.

The rollout cutoff applies to the current GitHub App installation. A MAC-verified
`installation.created` at or after the cutoff can propose v6 for a first install or a
deliberate reinstall. Continuously installed repositories keep their v5 caller.
Permission changes and repository additions use the existing v5 setup route for
repositories with no v6 proposal or activation. Leave `PUBLIC_WORKFLOW_TAG=v5`
while the v5 bridge is serving installations.

## Installation selection

For repository administrators, the [first-review instructions](installation.md#first-review-on-github)
cover the generated settings, runner and model, eligible PR and expected
Actions summary. The setup PR's caller identifies the selected channel.

The Worker matches the installation ID and creation time to the live GitHub
installation and the initial selection to stable repository IDs. A signed
continuation carries the original selection and release identity. A repository
that appears only in a later listing cannot enter the v6 cohort through that
continuation. A missing or oversized selection holds setup for review.

The proposal uses one GitHub setup PR per installation and repository. Its
deterministic branch is `review-sensei/setup-v6-<installation-id>`. A retry
reuses the existing proposal or respects its closure, including after cleanup.
A later install gets a distinct installation ID. An exact managed v5 workflow
can be replaced at its existing path. The replacement leaves repository
configuration, cleanup workflow, unrelated workflows, and PR recovery evidence
in place. The Worker scans up to 500 open pull requests across five pages of
100 before opening a proposal; an edited caller, competing setup PR,
incomplete open-PR read (`skipped_open_pull_requests_incomplete`), or activation
from a different installation generation holds the proposal.

The optional `V6_NEW_INSTALL_ONBOARDING` variable is a bounded JSON object.

| Field | Value |
| --- | --- |
| `app_id` | Numeric ID of the configured GitHub.com App |
| `setup_enabled` | Enables proposals. Defaults to false. |
| `start_at` | Rollout boundary in UTC as `YYYY-MM-DDTHH:MM:SSZ` |
| `tag_object`, `source_sha` | Exact signed annotated `v6` object and peeled reviewed workflow commit |
| `activations` | Array, initially empty. Each entry has `installation_id`, `repository_id`, lowercase `repository`, the proposal's signed `receipt`, and optional observed UTC `fenced_at`. |

Unconfigured production (`V6_NEW_INSTALL_ONBOARDING` unset) keeps its current
setup and broker behavior. When `V6_NEW_INSTALL_ONBOARDING` is configured with
`setup_enabled=false` (or omitted), post-cutoff `installation.created`
deliveries and any already-queued v6 continuations are intentionally held
(`v6_onboarding_paused`): no setup PR is opened, no fallback to v5 occurs, and
existing `activations` and v5 writer fences stay active. To resume held
deliveries after enabling `setup_enabled=true`, redeliver the original
authenticated `installation.created` webhook from the GitHub App's Recent
Deliveries within GitHub's 3-day webhook delivery retention window (or perform
a deliberate reinstall if the retention window has passed). Repeated
redelivery is idempotent and opens at most one setup PR per repository via the
deterministic `review-sensei/setup-v6-<installation-id>` branch history check.
The bounded activation list is for a limited rollout. Wider use needs
a reviewed way to maintain the same rollout evidence without expanding the PR
recovery ledger.

## Workflow compatibility

This rollout comparison records the v5 cut at
`40b4f52face3402fc3a9cd51387bde7cf53c3951` and the v6 onboarding baseline at
`af327bda6242548b71dc0391b1aa446f963b3977`. Check the executing workflow
revision and repository enrollment for the features of a later hosted run.

| Entry point | v5 onboarding | Candidate v6 |
| --- | --- | --- |
| Automatic | Opened, reopened, synchronize and ready-for-review on an eligible PR. | Same events. A read-only plan verifies the live head, open non-draft PR and base/head repository identities. `automatic_reviews=false` skips the run. |
| Writes off | Bootstrap plans the run. The hosted and local review jobs both require writes. | The coordinator checks admission for the exact head. The runner analyzes the immutable diff or verified conversation and writes its result to the Actions step summary. No reservation, writer credential, PR ledger entry, check, review or reply is produced. |
| Provider and runner | Hosted providers or local Ollama on the configured labeled runner. | Trusted default-branch configuration selects the same backend and labels. The plan and runner bind the same policy commit and provider settings. Local Ollama requires an available `self-hosted, linux, x64, ollama` runner and its configured model. Check availability for each cohort. |
| Manual | Dispatch a review on a selected PR, including full rescan or bounded review remaining. | Full review verifies the current maintainer, original event, default branch and live PR. It runs even if automatic reviews are disabled. A rerun reuses its operation ID. Remaining-only requests stop before inference because v6 lacks the retained coverage contract. |
| Top-level mention | Authorized PR comments can request a reply, full review/rescan, bounded remaining review or maintainer command. | The runner rereads the comment and verifies its author, association, PR, body digest and update time. A discussion gets one issue-comment reply. An explicit unedited full review (`@reviewsensei review` or `@reviewsensei rescan`) additionally requires current maintainer permission. Remaining-only and recognized maintainer commands stop with a diagnostic. |
| Inline mention | A created review comment can request a thread reply. | After the same source validation, the runner verifies the root belongs to this PR and posts one native reply to that root. The receipt binds its exact body and parent. An uncertain reply is reconciled before any retry. Thread resolution remains manual. |
| Protected branch | A repository may require the head-bound native check named `ReviewSensei` from the ReviewSensei App, or an exact Actions job context. | The candidate publishes a PR review when writes are enabled. The native App check is outstanding. Hold migration for repositories whose branch rules require it or any v5 job context until the required name, numeric producer ID and head are qualified. Keep unknown protection requirements in the held cohort. |
| Fork and draft | Automatic fork reviews are disabled. Drafts and deleted forks are rejected. | Automatic `pull_request`, inline `pull_request_review_comment`, and draft PRs fail live preflight before coordinator access or analysis. A maintainer (`admin`, `maintain`, or `write`) may trigger a v6 review on an open non-draft fork PR via `issue_comment` or `workflow_dispatch` on the default branch (ADR 0154); the workflow never executes the PR head. |
| Uninstall | Manual cleanup opens a PR to remove managed files. | Cleanup still removes the same caller path. A previously activated generation requires a coordinator drain and reconciliation of its PRs before replacement. |

All supported writes pass through one coordinator slot for the PR. The owner,
result, intent and receipt stay on the PR. The callable forwards only the
credential required by the selected provider. GitHub queues pending work in
the per-PR concurrency group. Its documented limit is 100 pending runs.
[GitHub workflow identity](https://docs.github.com/en/actions/reference/workflows-and-actions/contexts#job-context),
[concurrency](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/control-workflow-concurrency),
[inline reply contract](https://docs.github.com/en/rest/pulls/comments#create-a-reply-for-a-review-comment).

Admit a cohort only after its required workflows and merge controls are
qualified. Remaining gaps include bounded review-remaining, disposition and
approval commands, evidence-backed human reassessment, automatic thread
resolution and native check publication. A discussion reply does not resolve a
finding. Keep v5 available for repositories using these features. Before
migration, an authorized administrator can compare effective branch protection
and rulesets against run metadata for a representative head. Record the exact
check context and GitHub App ID. A passing Actions job from a different
producer cannot satisfy a producer-pinned App check. Use count-only results for
progress reporting. [GitHub protected branches](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches#require-status-checks-before-merging).

## Rollout sequence

1. Qualify the exact reviewed workflow candidate and the compatible Worker
   through protected CI and CodeQL. Use the [v6 candidate gate](releasing.md#verify-a-v6-workflow-candidate)
   to verify the installed planner and runner from both source-built wheels.
   Check each eligible cohort's runner, provider, workflow permissions and
   required checks. A separately approved channel move uses the signed old
   object lease. Verify the promoted object's signature, peeled source, public
   callable reachability and [post-move qualification](major-tag-validation.md)
   before enabling proposals.
2. Deploy the qualified Worker with proposals disabled. Verify the build,
   traffic, bindings, legacy v5 admission and the exact reachable v6 ref.
   Choose the cutoff when the serving rollout is ready. Enable proposals for
   authenticated post-cutoff lifecycle events.
3. Review the one setup PR and its signed receipt. Before activating it,
   resolve or explicitly hold each outstanding v5 publication, review session,
   and uncertain write on the repository. Check for customer-owned v5 callers
   and confirm that no old PR still needs v5 work. Leave a repository on v5
   when these checks are incomplete.
4. Add the receipt to `activations` with no `fenced_at`. Check that the v5
   writer and session grant fence is serving. Wait for requests begun on the
   previous deployment to finish before recording the observation time. The
   Worker requires a full hour after that time for older installation tokens
   to expire. Verify v6 status and the v5 write refusal, then merge the approved
   setup PR. The coordinator allows a new writer only on a PR created after
   this drain. Existing reviews and their evidence stay with their version.
5. Keep the activation while applying the existing acquisition hold and
   draining v6 for rollback or removal. Keep unresolved PRs in their current
   version. Restore the retained v5 caller only once leases are cleared. If
   v6 wrote PR effects, a strict per-PR rollback needs a v5 admission fence
   over those PRs or a reviewed forward recovery. A rollback before any v6
   effects can resume v5 after the drain.

## Existing repositories and v5 retirement

Start with repositories whose administrators explicitly choose migration. A
deliberate reinstall is the existing setup path when the whole installation
is in scope. For a shared installation, use a separately approved per-repository
setup PR and the same signed receipt, fence and drain. That entry point remains
to be implemented. Keep existing v5 references and broker support through
migration.

Count active App installations, repos verified on v5 or v6, unclassified
repos, v5 obligations awaiting resolution, and migrated repos with an active
rollback hold. Use the App owner's authorized installation inventory, default
branch workflow identities, existing setup PRs and retained PR evidence.
Publish only aggregate counts and coverage. Visible setup PRs and workflow
searches are partial observations. GitHub delivery retention is three days.
Personal security logs cover 90 days, and organization audit logs cover
180 days for organization owners. Record any gaps in the available audit
history and installation inventory. [Webhook delivery history](https://docs.github.com/en/webhooks/testing-and-troubleshooting-webhooks/viewing-webhook-deliveries), [personal security log](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/reviewing-your-security-log), [organization audit log](https://docs.github.com/en/organizations/keeping-your-organization-secure/managing-security-settings-for-your-organization/reviewing-the-audit-log-for-your-organization).

Request retirement only after a complete authorized active-inventory snapshot
shows zero v5 and zero unclassified consumers, zero unresolved or uncertain
v5 writes, drained writer credentials, passing exact-ref qualification for
required v6 workflow behavior, and a verified rollback or forward-recovery
path. Keep v5 serving whenever any outcome is unresolved. Retirement of the
broker bridge is a separate authorized production decision.
