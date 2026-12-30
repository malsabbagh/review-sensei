# GitHub App Registration

ReviewSensei supports an optional GitHub App identity for branded reviews and
installation-time setup pull requests. This document covers registration,
permissions, webhook configuration, key rotation, and revocation. The Python
library does not register a live App. The optional
[`deploy/cloudflare`](../deploy/cloudflare/README.md) package provides the
documented Worker ingress; operators still create the App in GitHub, provision
secrets, and approve the live deployment.

## Canonical Public Identity

Use the public ReviewSensei identity for all App-facing names, icons, links,
and setup pull request content:

- App name: **ReviewSensei**
- App description:

  ```text
  ReviewSensei opens reviewable setup pull requests for repository-owned GitHub Actions code reviews. You control the runner, provider credentials, and merge decisions.
  ```

- Homepage: `https://reviewsensei.dev`
- Public source/docs: `https://github.com/malsabbagh/review-sensei`
- Support: [`SUPPORT.md`](https://github.com/malsabbagh/review-sensei/blob/main/SUPPORT.md)
- Privacy and data handling: [`docs/data-handling.md`](https://github.com/malsabbagh/review-sensei/blob/main/docs/data-handling.md)
- Internal development repositories must not be presented as customer
  dependencies.

## Create The App

1. Open [GitHub App settings](https://github.com/settings/apps) and create a
   new GitHub App with the ReviewSensei name and icon you want to publish.
   GitHub documents the App creation flow in
   [Creating a GitHub App](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/creating-a-github-app).
2. Set the homepage to `https://reviewsensei.dev` and the setup URL to the
   public ReviewSensei repository or documentation at
   `https://github.com/malsabbagh/review-sensei`. GitHub's setup URL guidance
   is covered by the registration documentation above.
3. Leave the webhook disabled unless you have deployed a webhook ingress. If
   you use the Cloudflare package, follow its
   [deployment and secret steps](../deploy/cloudflare/README.md#configure-and-deploy),
   then configure the payload URL, content type
   `application/json`, and a webhook secret. ReviewSensei verifies
   `X-Hub-Signature-256` with that secret and rejects missing, malformed,
   invalid, or duplicate deliveries. See GitHub's
   [Validating webhook deliveries](https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries)
   guidance for the signature format.
4. Use **selected repositories** rather than all repositories so installation
   scope stays explicit.

## Least-Privilege Permissions

Request only the permissions needed by the features you deploy:

| Permission | Access | Why |
| --- | --- | --- |
| `Metadata` | Read | Required by GitHub for App identity and repository metadata |
| `Actions` | Read | Optional authenticated abandoned-analysis recovery: the separate `review_actions` capability reads live run/job completion evidence. Normal review and session writes keep their existing narrower capabilities |
| `Checks` | Write | Required to publish the one stable `ReviewSensei` check run that carries the merge gate (`github.reviews: blocking` and the default `auto-approve` mode). Review publication and otherwise-eligible auto-approval can proceed without it; the missing check is reported as `check_capability_unavailable`. Repositories relying on the merge gate must also grant the broker `check_publish` capability and mark this check required in branch protection |
| `Contents` | Write | Required to create the setup branch and generated files |
| `Pull requests` | Write | Required to open setup pull requests and publish App-identity reviews, inline replies, and top-level replies on pull-request conversations |
| `Workflows` | Write | Required because setup always creates or updates generated files under `.github/workflows/` |

GitHub's repository `Actions: read` permission also permits reading workflow
logs; it cannot be restricted to run/job metadata within this capability. The
reviewed recovery path fetches only bounded run/job metadata and never logs or
artifacts. Approving this optional permission therefore accepts that residual
token scope. Any future use of logs or artifacts needs a separate reviewed
trust-boundary decision; the token remains limited to the requested repository.

Setup provisions no repository variables, so `Variables` is not requested and
is not needed: setup and capability token requests never name the retired
scope, and a token response that still reports it fails closed.

`Checks: write` belongs to the App that publishes the review, because a check
run is owned by its producing App and a required check is matched to that
producer. An administrator who makes `ReviewSensei` a required check selects it
by the App's slug, so do not register a second App for checks. Note that GitHub
does not run required checks on pull requests authored by the App itself, so an
App-authored pull request can never be gated by its own check; ReviewSensei
withholds approval for those pull requests and reports `app_authored` instead of
pretending the gate applies.

When a check write is unavailable, the expected identity remains
`ReviewSensei` from the configured App slug; `doctor` still reports that same
identity even though no new check run was published for the head.

Do not request organization administration, secrets, or
unrelated repository permissions, including `Issues: write`, unless a separate
design explicitly requires them. ReviewSensei does not reply on ordinary
issues. GitHub documents the permission model in
[Choosing permissions for a GitHub App](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/choosing-permissions-for-a-github-app).
For an existing installation, accept the updated permission request before
expecting the `new_permissions_accepted` setup delivery.

## Webhook Events

The setup bootstrap handles the following webhook events:

| Event | Actions | Behavior |
| --- | --- | --- |
| `installation` | `created`, `new_permissions_accepted` | Create a setup pull request for selected repositories when `contents`, `pull_requests`, and `workflows` are write |
| `installation` | `deleted`, `removed`, `suspended`, `unsuspend` | No setup writes |
| `installation_repositories` | `added` | Create setup pull requests for added repositories |
| `installation_repositories` | `removed` | No setup writes |

All other events are acknowledged as no-ops before setup processing. Suspended
installations never produce setup writes.

For the Cloudflare deployment, set the payload URL to
`https://<worker-subdomain>.workers.dev/github/webhook`; the package keeps the
raw body out of the Durable Object and validates the payload inside the Worker.

GitHub's canonical event reference is
[Webhook events and payloads](https://docs.github.com/en/webhooks/webhook-events-and-payloads);
ReviewSensei handles `installation` and `installation_repositories` deliveries.

## Webhook Secret And Signature Verification

Set the App webhook secret in the runtime environment as
`GITHUB_APP_WEBHOOK_SECRET` by default, or inject a custom
`WebhookSecretSource`. The verifier:

- reads webhook bodies with a bounded size limit;
- compares `X-Hub-Signature-256` with HMAC-SHA256 in constant time;
- rejects empty or missing webhook secrets before signature comparison;
- rejects unsupported events, malformed JSON, missing repositories, and
  duplicate `X-GitHub-Delivery` values;
- records only delivery metadata and never raw webhook bodies, secrets,
  installation tokens, or authorization headers.

## Key Rotation And Emergency Revocation

Rotate GitHub App private keys through GitHub App settings and redeploy the new
PEM to the runtime secret store. Delete the old PEM after the new key has been
verified end to end.

For emergency revocation:

1. Suspend or delete the installation in GitHub App settings, rotate the App
   private key, or rotate the webhook secret.
2. Clear the runtime token cache and stop new setup or review writes.
3. Revoke externally stored installation tokens from your application or
   secrets store.
4. Treat installation deletion, suspension, permission downgrade, and webhook
   signature failures as authorization boundaries before publishing anything.

## Setup Pull Request Contents

Generated setup pull requests contain only:

- `.github/workflows/review-sensei-review.yml` with an immutable Action pin;
- `.github/workflows/review-sensei-uninstall.yml` with an immutable Action pin;
- `.reviewsensei.yml` with local-first provider defaults;
- a short pull request body naming the generated files, the optional provider
  credentials, and the default approval policy
  (`github.reviews: auto-approve`). If a retired
  `.github/review-sensei/config.yml` exists and is not a released generated
  shape, the body also lists the settings that one-time import carried into
  `.reviewsensei.yml`; released bytes at that path carry no operator intent and
  are replaced rather than imported.

The bootstrap creates no repository variables at all. The only two product
overrides are the optional `REVIEWSENSEI_PROVIDER` (canonical
`inference.backend`) and `REVIEWSENSEI_MODEL` (canonical `inference.model`)
Action variables an operator may set by hand. It never creates a blank secret
or reads/writes `OLLAMA_API_KEY`; operators add that value through Repository
Settings when they opt into cloud mode.

To uninstall, run the generated **Remove ReviewSensei setup** workflow. It uses
the repository's built-in `GITHUB_TOKEN` to open a cleanup PR that deletes only
the generated workflow/configuration files, including the retired
`.github/review-sensei/config.yml` location. This is intentionally manual:
GitHub revokes the App installation token when the App is uninstalled, so the
App cannot reliably create a PR after that event. The cleanup workflow leaves
learnings and secrets untouched for an operator to review and remove
separately.

Setup pull request content must reference only public ReviewSensei artifacts
and repositories. It must not present internal development repositories as
customer dependencies.

The setup service never includes private keys, installation tokens, webhook
bodies, authorization headers, or raw GitHub API responses in generated files,
PR bodies, logs, or errors.

### Updating an existing installation

Ordinary setup inspects the three generated paths at the default branch
commit and leaves existing callers unchanged. A recognized legacy caller
returns `skipped_v6_enrollment_required` even with a read-only starter.
Only verified enrollment can propose replacing an exact managed v5 caller.
For manual cutover, fence prior writers, settle pending writes, drain
outstanding tokens and check stable admission before switching callers.
A Worker deployment does not replay historical deliveries.

## GitHub App setup lifecycle

If stable admission is off or unset, new proposals are drafts. Enable
stable admission before marking them ready. If the operator has explicitly
pinned a different workflow ref, ordinary
setup opens a draft and explains the conflict. The operator must align the
pin with stable or remove the override before marking the proposal ready.

The App generates a caller for `review-sensei-v6.yml@v6-stable` and keeps
`.reviewsensei.yml` as the repository configuration. The caller requests
`contents: read`, `pull-requests: read`, `issues: read`, `checks: read`,
`actions: read` and `id-token: write`. It reads no repository variables. Package defaults keep `github.writes: false`
and `github.artifacts: none`, so nothing publishes and no artifact uploads
until the operator enables them; `github.automatic_reviews` and
`github.mentions` default to `true`, and `github.reviews` defaults to
`auto-approve`.
Cloud review and conversation operations use GitHub-hosted compute; local review
and conversation operations use the operator's labelled self-hosted runner.
Either compute path supports automatic/manual review (`github.automatic_reviews`),
learning proposals and learning PRs (`github.learning`), artifacts
(`github.artifacts`), and authorized `@reviewsensei` replies (`github.mentions`, with
`github.writes: true`). Automatic fork review remains
disabled.

The App may pass the customer-owned `OLLAMA_API_KEY` secret by name only. It
does not create, fetch, reveal, log, persist, or place the secret value in a
setup PR. Add the secret manually when enabling cloud mode.

| Delivery | Reconciliation | Write rule |
| --- | --- | --- |
| `installation.created` | Inspect every selected repository, including reinstall | Propose stable for new setups. Ordinary delivery preserves every existing caller. |
| `installation.new_permissions_accepted` | Repeat the same selected-repository inspection | Reuse one open setup PR; custom/malformed/future -> zero writes |
| `installation_repositories.added` | Inspect only added repositories | At most one deterministic stable setup PR per repository |
| removed/deleted/suspended/unsupported | Do not reconcile setup | No setup write |

In receipt mode, only the authenticated selection from the original
installation event can create a proposal. Permission updates and repository
additions can recognize an existing proposal. After granting permissions,
redeliver the original signed installation event for the selected repositories.
Enrolled proposals start in draft even when stable admission is enabled.
Check the promoted release against the enrollment pin before marking one ready.

The Worker creates a branch from the default branch head and proposes only
the generated paths. An empty repository needs a first commit before setup.
Setup never fetches the release channel. Runtime authorization checks GitHub's
signed workflow ref and SHA plus repository and installation identity. A tag
move alone does not revoke a run. See [ADR 0176](adr/0176-stable-setup-and-oidc.md).
Release ordering and rollback are documented in [`docs/installation.md`](installation.md)
and [`deploy/cloudflare/README.md`](../deploy/cloudflare/README.md).
