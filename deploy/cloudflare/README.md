# ReviewSensei Cloudflare Worker package

This package deploys the optional ReviewSensei GitHub App installation
bootstrap without a Cloudflare Container. The Worker handles webhook
validation, GitHub App authentication, and setup pull requests directly.
The Worker stores nothing. `DeliveryLedger` and `BrokerLedger` are removed.

It is not a hosted review engine: customer repositories still run the review
workflow and provider compute in their own GitHub Actions setup. The Worker
does not dispatch reviews and does not invent a SHA-based concurrency key.
Hosted PR-scoped latest-wins admission is owned by the reusable workflow
`.github/workflows/review-sensei-run.yml`.

## Runtime shape

```text
GitHub App webhook
    -> Worker /github/webhook
       -> bounded HMAC gate and payload validation
       -> Web Crypto RS256 GitHub App JWT
       -> installation token and idempotent setup pull request
       -> signed setup cursor, self service binding, /github/setup-continue

GitHub Actions OIDC
    -> Worker /github/token
       -> exact reusable-workflow claims and server-side installation lookup
       -> one capability-scoped installation token
       -> HMAC session grant when a mutation is requested
```

The Worker never stores raw webhook bodies, installation tokens, private keys,
diffs, provider output, or GitHub API response bodies. It has no Durable
Object, KV, D1, or R2 binding. The existing setup branch and pull request
provide setup idempotency: GitHub returns 422 when the branch or pull request
already exists, and that response is treated as done.

## Free-tier requirements

The Worker-only package is compatible with the Cloudflare Workers Free plan.
It does not declare `@cloudflare/containers`, a Container image, or a Durable
Object binding. No Docker installation or Workers Paid plan is needed for this
package.

Cloudflare's current Free limits are documented in the official pricing pages:

- [Workers pricing](https://developers.cloudflare.com/workers/platform/pricing/)

The relevant Worker limit is 100,000 requests/day. Limits reset at 00:00 UTC;
exceeding a Free quota makes that operation fail instead of creating an
overage charge. GitHub API calls are still subject to GitHub rate limits and
the configured App permissions.

## Prerequisites

- A Cloudflare account on the Workers Free plan.
- Node.js supported by the installed Wrangler release.
- A registered GitHub App with the setup permissions and installation events
  documented in [`docs/github-app-registration.md`](../../docs/github-app-registration.md).
- The App's webhook URL set to the deployed Worker URL and JSON content type.

The App needs `Contents: write`, `Pull requests: write`, and `Workflows: write`
repository permissions. `Pull requests: write` covers reviews, inline replies,
and top-level replies on pull-request conversations; the App does not need
`Issues: write`. Setup provisions no repository variables, so the App needs no
`Variables` permission: no setup or capability token requests the retired
scope, a webhook delivery from an installation that still carries it is
handled exactly like one that does not, and an installation-token response
that still reports it fails closed. `Workflows: write` is required because
setup always writes generated workflow files. Enable the `Installation` and
`Installation repositories` events.

If the App was already installed before `Workflows: write` was added, accept
the updated permissions in the repository installation settings. GitHub then
sends `installation.new_permissions_accepted`; that delivery is the retryable
setup trigger for ordinary installations. In optional receipt mode,
redeliver the original signed installation event after granting permissions.
Only its authenticated selection can create a proposal. Unselected additions
and permissions updates can recognize a prior proposal but cannot reserve
an unfenced setup branch.

## Configure and deploy

Use Python 3.11+ with PyYAML, the repository development dependencies and
an authenticated GitHub CLI. The package deploy command reads the workflow
and contract from GitHub at the signed stable commit, checks compatibility
and rechecks the release identity. A shallow checkout is sufficient.
The first signed stable promotion must precede Worker publication, even
when stable admission is disabled. Draft staging can begin after that
promotion and before general activation.
Before deployment, follow the [exclusive release window](../../docs/releasing.md#worker-publication-window).
The release owner must pause automatic and manual stable promotions and
drain queued and running promotions. Keep the pause in effect through the
post-deploy check. If exclusive access is unavailable, defer publication.
Run from this directory.

```bash
npm ci
npx wrangler login
npx wrangler secret put GITHUB_APP_ID
npx wrangler secret put GITHUB_APP_PRIVATE_KEY
npx wrangler secret put GITHUB_APP_WEBHOOK_SECRET
npx wrangler secret put REVIEWSENSEI_SIGNING_KEY
npm run deploy
npm run check:stable
```

`REVIEWSENSEI_SIGNING_KEY` is the HMAC root for session grants and setup
cursors. Separate keys are derived with HKDF labels `session-grant-v1` and
`setup-cursor-v1`. A missing key refuses with `configuration_unavailable`.

After deploy, add a Cloudflare WAF rate-limiting rule on `POST /github/token`
and `POST /github/session-grant` in the Cloudflare dashboard. That rule is a
deploy step outside this repository. The Worker does not declare a
`ratelimits` binding and does not depend on the rule to be correct. GitHub's
own App installation limits still apply.

`GITHUB_APP_ID` is the numeric App id. `GITHUB_APP_PRIVATE_KEY` is the PEM key
issued by GitHub; paste it exactly as provided. `GITHUB_APP_WEBHOOK_SECRET`
must exactly match the secret in the GitHub App webhook settings.
`GITHUB_API_URL` is optional and defaults to `https://api.github.com`; use a
non-secret Worker variable only for a GitHub-compatible API endpoint you
operate.

Keep `V6_WORKFLOW_TAG=v6` for source callers and `PUBLIC_WORKFLOW_TAG=v5` for
the legacy broker. `v6-stable` is always admitted in standard GA mode
(`V6_WORKFLOW_TAG=v6` with no pilot, pin, or enrollment overrides). New
ordinary repositories receive a ready `@v6-stable` proposal whenever the
coordinator admits ordinary `@v6-stable` runs for that repository, and a
draft otherwise (including conflicting explicit workflow pins, unset or
non-`v6` `V6_WORKFLOW_TAG`, `V6_PILOT_REPOSITORIES`, or
`V6_ROLLBACK_REPOSITORIES` holds). Verified enrollment proposals remain in
draft pending operator confirmation of the release pin. Deploying this
Worker immediately activates both ordinary and receipt-enrolled `@v6-stable`
admission even if `V6_STABLE_ENABLED=false` was previously set: verify both
post-promotion canaries on the prior Worker before upgrading. The remaining
controls have distinct scopes (not interchangeable):
`V6_ROLLBACK_REPOSITORIES` blocks only new acquisitions for listed
repositories (not future installs or settlement), `REVOKED_V6_WORKFLOW_SHAS`
withdraws only listed revisions, and `BROKER_ADMISSION_MODE` applies a
global Worker hold. If you need a blanket hold, verify
`BROKER_ADMISSION_MODE` or defer deployment.

If GitHub rejects a draft, the Worker logs `held_draft_creation_rejected`
with the delivery ID and keeps the setup branch for recovery. It never
retries as a ready PR. Check [draft availability](https://docs.github.com/en/rest/pulls/pulls)
and App permissions. Both ordinary setup and enrollment reserve PR creation
for the delivery that created the ref.
Redelivery only reads the outcome if that ref already exists. For an orphan,
follow the recovery steps below before redelivery.
If drafts are unavailable, keep the branch unmerged. Verify the App author,
unchanged default-branch parent, generated files and stable admission.
For enrollment, also confirm the promoted release, activate the receipt,
fence the legacy writer, settle outstanding writes and wait for token drain.
Only then may a maintainer manually open a PR from that verified branch.
If the parent or generated files have changed, stop for manual reconciliation.
Enrollment uses one create-only branch per installation and repository,
`review-sensei/setup-v6-<installation>-stable`. A reserved ref without
a matching proposal logs `held_enrollment_branch_conflict`. Pause setup
and wait for in-flight deliveries to finish. If the branch backs an open
proposal, reconcile that PR with its owner. A closed proposal blocks
redelivery even after the default branch advances. For a verified App-owned
orphan with no PR, a maintainer can archive the branch under a different
name, resume setup and redeliver the original signed event. Never move an
unknown or customer-owned branch. The Worker never replaces an existing ref.

Explicit `V6_WORKFLOW_REF` and `V6_PILOT_WORKFLOW_REF` values use the full
workflow path followed by `@refs/tags/<tag>` or an exact 40-hex commit pin.
Branch refs such as `@refs/heads/main` are unsupported. Configure a trusted
release tag or immutable commit instead. If an explicit runtime pin excludes
the stable caller, fresh setup still proposes stable as a draft. Align or
remove the explicit pin before marking the proposal ready. The primary
setting takes precedence over the pilot setting. No pin value is published.

The App renders `review-sensei-v6.yml@v6-stable` from the bundled caller for
new installations, including newly added repositories. It reads no
release tags, public workflow files or remote contracts during setup.
The broker and coordinator use the verified GitHub Actions OIDC workflow ref
and SHA for the run. A promoted tag can point to a newer commit while an
older run finishes. Explicit commit pins and enrollment restrictions still
apply. See [ADR 0176](../../docs/adr/0176-stable-setup-and-oidc.md).

Before deploying this policy, review the release history for both accepted
legacy channels. A rerun of an older v4 or v5 job can obtain fresh signed
claims even if the channel has moved. Identify any revisions no longer
trusted for fresh exchanges and configure their withdrawal before rollout.
If the history is incomplete or the retirement decision is pending, hold
deployment. Repeat this review before retiring a release. Tag movement
alone never withdraws authority.

To withdraw specific legacy workflow revisions, set the dashboard variable
`REVOKED_LEGACY_WORKFLOW_SHAS` to comma-separated full 40-hex workflow SHAs.
Include every signed SHA to withdraw, including tag objects where applicable.
The legacy broker rejects new exchanges and existing session grants for
listed revisions. Missing or empty disables this list. Malformed entries
hold all legacy exchanges and grant checks. This does not revoke previously
issued GitHub tokens. Account for those tokens separately.

Use `REVOKED_V6_WORKFLOW_SHAS` in the same format for all v6 channels,
including pilot, qualification and enrolled repositories. The Worker and
coordinator both enforce it. Withdrawal blocks all requests by that revision,
including settlement. Drain trusted writers before planned withdrawal.
For an emergency withdrawal keep the hold in place and reconcile outstanding
authority separately.

For the optional `V6_NEW_INSTALL_ONBOARDING` policy, leave the top-level
`tag_object` and `source_sha` intact for existing source receipts. Add
`stable_release` with its own `tag_object` and `source_sha` to allow new
enrollments. Drain writers before updating that pair. Stable receipts and v5
writer fences survive rotation. Missing `stable_release` holds new enrollment
and enrolled stable runs. A runtime hold also blocks enrolled stable runs.
Ordinary installations need none of these pins.

Before rotating or removing an enrollment pin, add each affected repository
to `V6_ROLLBACK_REPOSITORIES` to block new acquisitions. Keep stable admission
enabled and the original pin in place while existing writers release and
reconcile. Verify all affected slots are idle before changing the pin, then
remove those repositories from the rollback list. If the pin changed early,
hold acquisitions and restore the original authorized pin for settlement.
Keep the hold if the old release is no longer trusted. A global admission
hold also stops settlement, so it cannot serve as a drain.

### Planned Worker rollback

Pause setup and enrollment changes. Block new acquisitions for every
affected repository with `V6_ROLLBACK_REPOSITORIES` and verify the hold.
Keep the trusted original pins and admission in place until all writers
have drained, pending writes are reconciled and tokens are revoked or
expired. Do not proceed if the full affected set or drain cannot be verified.
Then verify the hold before restoring the Worker and again after
redeployment. With `keep_vars: true`, existing dashboard variables are
preserved across deployments. Keep repository holds in place until the
restored release, caller compatibility and both canary results are
verified. Reconcile any receipt changes before lifting the repository holds.

### Stable caller compatibility

The Worker bundles the caller from signed stable release v0.9.11
(`59cf44a6f81f4acc7562854a38fc4ac82219684d`). CI checks its original
digest from that release's setup contract and the rendered stable caller.
When changing the caller, qualify and promote a compatible release first.
The read-only promotion preflight checks the pinned caller against the
signed candidate's inputs, secrets and job permissions. Both preflight and
the Worker deployment check require the signed commit's setup contract to
identify the exact published Python pair and match the workflow digest.
The promotion check also verifies retained caller
interfaces independently of the current fixture. Record each shipped
contract in `SHIPPED_CALLERS`, refresh the fixture digests from the
qualified release and run both suites before deployment. Preserve earlier
interfaces until their callers have explicitly retired.

After deployment, set the GitHub App webhook URL to:

```text
https://<worker-subdomain>.workers.dev/github/webhook
```

The endpoint accepts `POST` only. `GET /healthz` is a liveness check and does
not verify GitHub App configuration.

Broker review/comment witnesses and installation inventory reads retain a
512 KiB limit per response and at most ten physical requests per inventory.
An oversized page retries with sizes 100, 50, 25, 5 and 1, restarting the
inventory at page one after each size change. Failed reads consume the same
request allowance; no partial inventory becomes authority. Invalid responses,
an oversized individual item and exhausted budgets still fail closed. App
identity and exact-head review checks remain required.

This pagination behavior is Worker code and needs no Python/npm publication or
public-tag movement. It does not change the installed hosted caller's separate
reservation-cleanup reader. A cleanup warning after an oversized history must
be investigated against the durable ledger; it does not prove that a
reservation was released. Do not delete history or reset the ledger to bypass
the failure.

The acceptance cases in `test/github-history.test.ts` exercise the production
HTTP decoder and all three affected readers:

| Requirement | Test evidence |
| --- | --- |
| Large history, full-object retention | Synthetic 27-comment / 620,839-byte captured shape; 100 and 250 metadata-heavy objects; later-page overflow |
| Original read limits | Header and streamed overflow cancellation; oversized individual object; ten-request exhaustion; unterminated 1,000-item inventory |
| Fail-closed authority | Invalid status/shape/page length; interrupted walk; foreign App marker; stale and current-head submitted reviews |
| Installation reconciliation | Adaptive complete inventory and invalid repository name; only the existing token-creation request is non-GET |
| Cleanup capability isolation | `test/token-broker.test.ts` proves current/moved-head release-only exchange skips history and issues no mutation grant |

These local cases do not establish a successful deployed review or qualify the
installed caller's cleanup reader. A production retry must separately check
the current head, active reservation, publication readback and actual coverage.

## Local development

Create a local-only `deploy/cloudflare/.dev.vars` file (it is ignored) with:

```text
GITHUB_APP_ID=123456
# Put the PEM value here locally using Wrangler's quoted multiline dotenv syntax.
# Never commit the real key or this local-only file.
GITHUB_APP_PRIVATE_KEY="REPLACE_WITH_LOCAL_PEM_VALUE"
GITHUB_APP_WEBHOOK_SECRET=replace-me
```

Then run:

```bash
npm run dev
```

Wrangler emulates the Worker locally. Do not commit a real
private key or webhook secret, and do not place credentials in generated setup
files or logs.

## Delivery and retry behavior

There is no webhook deduplication store. Two deliveries for the same
repository both run. Branch creation and pull request creation return 422
when they already exist, and that response is treated as done. GitHub does
not redeliver automatically. A manual redelivery reruns the same idempotent
setup.

Multi-repository setup posts an HMAC-signed cursor to the Worker's own
`/github/setup-continue` route through the `SELF` service binding, inside
`waitUntil`, not through the public URL. The cursor carries the installation
id, delivery id, page, offset, and expiry. Each step re-reads
`/installation/repositories` and the installation permissions. If that listing
changes, setup restarts at page 1. There is no durable alarm. If a
continuation request is lost, setup stops part way; redeliver the webhook or
wait for the next `installation_repositories` event. Setup failure logs
contain only `delivery_id`, `error_code`, and the failure count.

The Worker validates the signed payload before any GitHub API call. It creates
one setup branch and pull request per selected repository, checks for an open
setup pull request before writing, and rechecks after branch creation to close
the race between concurrent deliveries. Insufficient App permissions produce
a skipped result without writing to the repository.

An install that selects more than one repository, and an installation
lifecycle event whose payload omits the repository list, is reconciled one
repository per alarm. The Workers Free plan allows 10 ms of CPU and 50
subrequests per invocation; reconciling several repositories inside the
webhook invocation exceeds those limits and GitHub records a 503. The webhook
claims the delivery, stores a bounded continuation cursor, arms the ledger
alarm, and only then returns 202. Each alarm reconciles one repository and
arms the next. The lease is refreshed on each step. Transient GitHub failures
retry that repository after one second, then five seconds. A fatal configuration
error, or a repository that still fails after retries, releases the claim and
retains an outcome record with the stable error code, failure count, and
repository slug for the one-hour retention window. Logs record the error code
and failure count only.

When setup permissions are available, the Worker creates the setup pull
request and no repository variables at all: the generated files are the whole
provisioned surface, and the only two product overrides are the optional
`REVIEWSENSEI_PROVIDER` (`inference.backend`) and `REVIEWSENSEI_MODEL`
(`inference.model`) Action variables an operator may set by hand. Cloud
credentials are repository secrets the operator must add manually per backend:
`OLLAMA_API_KEY`, `OPENROUTER_API_KEY`, or `OPENAI_API_KEY`; the Worker never
creates blank secrets.

The generated setup PR includes a manual **Remove ReviewSensei setup** workflow.
Running it uses the repository `GITHUB_TOKEN` to create a cleanup PR for the
generated workflow/configuration files, including the retired
`.github/review-sensei/config.yml` location. An App installation token is
revoked when the App is uninstalled, so the Worker cannot reliably create that
PR from an `installation.deleted` webhook. Learnings and secrets are left for
explicit operator cleanup.

### Existing installations and setup migrations

Generated files are marked `ReviewSensei setup version: 5`. The Worker
inspects the three generated paths at one default-branch commit, bounded
to 128 KiB each. Ordinary deliveries leave all existing callers unchanged,
including managed legacy callers with a read-only starter. A current config
cannot prove that earlier writers have drained. Only verified enrollment
can propose a caller-only replacement for an exact managed v5 caller. It
preserves configuration and cleanup workflows. For manual migration, block
v5 writers, settle pending writes and drain outstanding tokens before
enabling v6. Existing `@v6` and `@v6-stable` callers keep their channels.
Before proposing stable, the App checks for open setup-v3, setup-v4 and
setup-v5 PRs targeting the default branch, even after it advances. Unknown
callers are skipped without writes.

The retired
`.github/review-sensei/config.yml` path is not part of the managed set: the
Worker reads it once, only when it is about to open a setup pull request, to
translate recognized operator settings into the generated `.reviewsensei.yml`
(released generated bytes carry no operator intent and are replaced, not
imported). It never writes or deletes that path, and the generated uninstall
workflow is what retires it.

The legacy catalog contains the union of byte-exact released pre-marker and
setup-v2 Worker/Python artifacts. Current-v3 recognition is byte-exact for any
valid public workflow SHA so v3 clients can migrate. The Worker recognizes exact released
legacy callers. A caller with a custom runner needs manual migration.
Pause setup and wait for pending deliveries to finish before switching
enrollment modes. Both modes respect closed proposals across the ordinary,
source enrollment and stable enrollment heads for the same installation.

Setup checks up to five pages of 100 open PRs targeting the default branch.
If `skipped_open_pull_requests_incomplete` persists, pause setup and check
the full proposal history with a maintainer. Reconcile prior proposals
and confirm there is no existing caller or outstanding writer before using
[manual stable setup](../../docs/installation.md#manual-setup-for-a-complex-v6-caller).
Do not bypass verified enrollment for an existing installation.

Ordinary setup and verified stable enrollment share one create-only branch
per repository and installation, `review-sensei/setup-v6-<installation>-stable`.
Only the delivery that creates this ref may open a PR, preventing overlapping
deliveries across a mode switch from opening two proposals. An existing
matching branch without a proposal logs `held_setup_branch_conflict` (or
`held_enrollment_branch_conflict` in receipt mode). A mismatch returns
`skipped_branch_conflict`. Reconcile open proposals with their owners and
respect closed proposals. For an orphan, follow the same pause, verification
and archive steps as for enrollment before redelivery. Never move an
unknown branch or retry while another delivery is still active.
The legacy broker accepts its configured tag and migration channels `v4`
and `v5` only on the canonical reusable workflow path.

Deployment does not replay old deliveries. Ordinary setup can retry a
fresh install on permission acceptance or repository addition. In receipt
mode, grant the required permissions and redeliver the original signed
installation event with the authenticated selection. Only that selection
can propose setup. Enrolled proposals always open in draft. Verify the
promoted release matches the enrollment pin and complete the writer
cutover before marking the PR ready.

### Setup-v5 execution and broker boundary

Cloud review and `@reviewsensei` reply operations use GitHub-hosted compute. Local
review and reply operations use the labelled self-hosted runner. Both provider
modes support automatic/manual review, learning proposals, optional artifacts,
and bounded multi-turn PR conversations. Cloud mode sends the selected review
or conversation context to Ollama Cloud; local mode keeps it on the configured
local service. An authorized mention receives a temporary 👀 reaction until the
reply or another terminal outcome.
Generated write and artifact switches default to false. When automatic review
and GitHub writes are enabled, only a validated clean exact-head review whose
bounded final thread sweep is fully resolved emits `APPROVE`. Findings, open
threads, ineligible pull requests, and `@reviewsensei` replies remain ordinary
`COMMENT` events, and the existing per-head marker prevents duplicate writes.
The generated caller may forward `OLLAMA_API_KEY`, `OPENROUTER_API_KEY`, or
`OPENAI_API_KEY` from repository secrets by name only; the App never creates,
retrieves, logs, persists, or reveals any of those values.

The isolated `POST /github/token` route accepts a bounded OIDC exchange for
`review_publish`, `review_status`, `inline_reply`, `issue_reply`, or
`learning_write`. It checks the signed workflow identity against the allowed
refs and binds the run attestation to both ref and SHA. It rejects
forks and unsupported runner environments/events, resolves the installation server-side,
and refuses an OIDC `iat` older than five minutes. There is no replay set
and no worker rate counter. Public JWKS reads are cached for five minutes with
concurrent refresh coalescing. Enrollment is `known` when an App-authored
submitted review has `commit_id` equal to the head, or an App-authored
operation record already exists; otherwise it is `enrolled`. A session grant
is an HMAC over the scope, attestation digest, audience, run id hash, and
expiry, with a 10-minute TTL. The Worker does not record one-use; the
repository records the consumed grant digest. The route is no-store and has no
CORS contract. Grant verification authenticates the original scope and run
identity locally, without contacting GitHub for the current tag target.

For a failed exchange, stream the Worker logs while reproducing the workflow:

```bash
npx wrangler tail reviewsensei-github-app --format json
```

`github_broker_failed` entries contain only a normalized `error_code`, the
bounded capability name, and (when Cloudflare supplies one) the `cf_ray` request
identifier. `oidc_*` codes identify assertion validation, `broker_*` codes
identify policy, replay, or installation decisions, and `github_*` codes
identify GitHub API or App failures. A code such as
`github_capability_issue_failed_422` preserves only GitHub's HTTP status; raw
tokens, claims, response bodies, and exception text are never logged or returned.

The token and session-grant routes report typed temporary workflow-identity
lookup failures as HTTP 503 with `github_workflow_lookup_temporary`. This covers
upstream 429/5xx, explicit 403 rate exhaustion or positive Retry-After, and
lookup transport failures/timeouts without a known authorization rejection.
Malformed/oversized responses, ordinary 401/403/404 and identity/policy/control
refusals retain their existing refusal behavior. No token or verified session
is returned on either failure route. Older outer-403 responses retain their
existing client classification; upstream metadata alone does not promote them.

There is no automatic lookup or capability-request retry. Inspect the original
attempt, safe retry/reset metadata and uncertain effects before choosing an
authorized next action. An elapsed reset does not settle an unfinished caller
or authorize a fresh review, recovery, allowance or policy change.

Capability and setup installation tokens require the returned permission map to
exactly match the requested map plus GitHub's mandatory `metadata: read`;
responses that omit metadata fail closed. `review_publish`, `review_session`,
`review_status`, `inline_reply`, and `issue_reply` explicitly request read-only
`contents: read` (never `contents: write`, which remains restricted to
`thread_resolve` and `learning_write`) so private-repository GraphQL commit
lookups and repository content reads succeed when GitHub downscopes explicit
installation token requests. Unrequested `contents: read` grants (for example
on `check_publish` or `review_actions`) are rejected if returned. The retired
Variables scope is not in the
recognized permission set at all: setup provisions no repository variables, so
nothing requests it, and a token response that still reports it under either
GitHub spelling (`variables` or `actions_variables`) fails closed as an unknown
permission instead of being normalized and accepted.
Any unknown returned permission, unexpected level, or requested-level mismatch
also fails closed: the broker issues a token only after GitHub's returned map
matches the approved capability contract exactly. This can temporarily reject
an exchange while an App permission change is still reconciling; accept the
updated installation permissions and retry from a fresh workflow run rather
than accepting a downgraded or newly introduced permission automatically.

When GitHub introduces a documented implicit permission or a new capability
needs one, treat it as a broker-policy change: confirm the GitHub behavior,
assess the capability's minimum scope, add a capability-specific explicit
opt-in with accept/reject regression tests, and update this contract. Do not
broaden the generic adapter to tolerate unrecognized read or `none` grants.

## Rollback and operations

Deploy from a known Git commit. `DeliveryLedger` and `BrokerLedger` are
removed. Migration `v3` deletes those classes. To roll back the Worker code,
redeploy the previous Worker version, then verify `GET /healthz` and send a
signed test delivery from GitHub. That older migration recreates empty
ledgers, so replay ids, rate counters, and enrollment witnesses start empty.
In-flight setup continuations are dropped at deploy. Setup for an affected
installation is rerun from the start. Rotate secrets with `wrangler secret put`
and redeploy.

This repository does not run `wrangler deploy` or register the GitHub App as
part of CI. Those are operator-owned external writes and require the target
Cloudflare account, GitHub App, and production approval.

## Optional physical control protocol

A controlled caller can prepay finite broker-internal liability and send a closed
`control_budget` with operation/request IDs, original absolute deadline and an
internal dispatch ceiling. The broker gates its actual OIDC/GitHub fetches and
returns a scoped `control_receipt`; existing authentication and source checks
still apply. Controlled Python clients reject missing or changed receipts and
never refund unused or uncertain liability. Legacy callers send no new metadata.
See [Proposed ADR0088](../../docs/adr/0088-broker-physical-dispatch-control.md).

This source-only opt-in is not deployed or selected-CLI-qualified by its fixture
suite. Run `npm test` and `npm run typecheck` here, then from the repository root
run `python -m tests.epic238_broker_control_qualification -v` to verify actual
production policy through the synthetic external transport bridge. No credential,
permission, deployment or public-channel change is part of that test.
