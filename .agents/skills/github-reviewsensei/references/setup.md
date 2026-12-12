# Setup and first review

## Standard App onboarding

1. Use the official [ReviewSensei GitHub App](https://github.com/apps/reviewsensei).
   Confirm the exact repository is selected and check for its existing setup
   PR. Inspect the proposed caller, uninstall workflow and `.reviewsensei.yml`.
   The caller's `uses:` line is authoritative for its channel. Production uses
   `review-sensei-v6.yml@v6-stable` once activated. Existing bare `@v6`
   installations stay source-built. Neither standard channel needs a receipt. If a
   receipt header **is** present, follow the
   [operator runbook](https://github.com/malsabbagh/review-sensei/blob/fbfb7e628b76a972d50f289207fb1f43bdce1010/docs/v6-new-install-onboarding.md#rollout-sequence);
   the operator must verify activation, writer fencing and drain before merge.
   Do not manufacture, copy or remove receipts.
2. Confirm the repository owner's choice of backend, compatible model and
   runner. Keep `github.writes: false` for a new read-only smoke. A local
   Ollama runner needs an online Linux x64 Actions runner with labels
   `self-hosted`, `linux`, `x64`, and `ollama`, and the configured model
   available on loopback. A hosted route needs its named Actions secret
   provided by the owner, not a value in the workflow or `.reviewsensei.yml`.
3. An authorized owner reviews and merges the setup PR. Exercise an eligible
   **new non-draft PR from a branch in the same repository**. On V6 with
   writes off, look for **ReviewSensei read-only review** in the Actions job
   summary and confirm the exact head. Do not expect a PR review, check or bot
   reply. Enabling native publication is a separate policy choice. The
   App does not set required checks or modify branch protection.

## Manual caller for a complex repository

Use an existing App installation plus a reviewable caller PR when the setup
proposal is absent or cannot safely preserve customizations. A checked-in
workflow does not install the App or bypass broker admission, even for a
read-only review.

1. Inventory the existing caller, setup PRs, trusted policy and the actual
   reusable workflow ref. Check the effective default-branch policy and
   approved runner/provider choices. To inspect an existing checkout without
   changing it:

   ```bash
   review-sensei-github setup --check --public-workflow-tag v6-stable --json
   review-sensei-github setup --diff --public-workflow-tag v6-stable
   review-sensei config show --explain
   ```

   The examples select production `v6-stable`; inspect the existing caller
   and qualify its selected ref before changing it. Use `--workflow-file` for a non-default path.
   These commands test an installed package's caller contract and print a
   proposed diff, not a live install status. A missing file needs a caller proposal; an unrecognized
   custom caller can need manual review even if its supported runner input is
   valid. Do not force migration or `--write` over it. For the GitHub package
   version, query `importlib.metadata.version("review-sensei-github")` in the
   Python environment owning its entry point.
2. Start from the official
   [small V6 caller](https://github.com/malsabbagh/review-sensei/blob/fbfb7e628b76a972d50f289207fb1f43bdce1010/.agents/skills/migrate-reviewsensei-v6/resources/review-sensei-review-v6.yml)
   directly from reviewed upstream source, not from the target checkout or
   copied skill folder; the migration skill need not be installed. The template
   is a reference, not an arbitrary third-party workflow or the legacy V5
   example. The checked-in example is the upstream source-channel fixture. For a new
   production caller, select the verified `@v6-stable` ref; do not change an
   existing deployment merely because the example differs. Resolve the customer's
   selected reusable workflow ref and compare its inputs with the
   [reviewed V6 callable](https://github.com/malsabbagh/review-sensei/blob/fbfb7e628b76a972d50f289207fb1f43bdce1010/.github/workflows/review-sensei-v6.yml).
   If they differ, use the upstream caller and docs for the actual qualified
   commit. Do not download into the checkout, execute, or activate a workflow
   just because a skill links to it. With authorization, prepare changes at
   `.github/workflows/review-sensei-review.yml` on an isolated branch. Retain
   the same-repo non-draft/event and human-comment guards, required identity
   inputs, read-scoped workflow permissions with Actions OIDC, and only the
   named secret mappings the callable declares. Keep the reusable call;
   don't add a step to check out, install or execute PR-head code. Preserve
   owner policy, uninstall behavior, unrelated workflows, and existing
   secret references.
3. If an authorized custom **hosted** Linux runner is needed, add only the
   declared `jobs.review.with.hosted_runner` input, for example
   `org-review-linux` when that exact runner exists and is trusted.
   Use one label, not an array or runner group; without the input the hosted
   default is `ubuntu-latest`. The setting applies to both planning and
   hosted review, which has access to the selected credential. It is not a
   provider selector and does not replace the local Ollama job's label set.
   Never choose a runner merely because the repository is private or public.
4. Check the prepared diff against the actual callable inputs and
   `.reviewsensei.yml` schema. Publish only the authorized reviewable change.
   List any owner tasks still pending, such as repository enrollment, runner
   provisioning, Actions secret setup, setup PR merge, or publication
   enablement. Do not claim those are done from a successful local check.

## Example read-only first-review policies

For a public repository whose owner has approved Ollama Cloud inference and
supplied `OLLAMA_API_KEY`, the canonical hosted runner and backend defaults
can be used for a read-only smoke:

```yaml
schema: 1
inference:
  backend: cloud-ollama
github:
  writes: false
```

For a private repository that must keep model input on its trusted runner,
use the default local route on the labeled runner and do not opt into a
remote Decision pass:

```yaml
schema: 1
inference:
  backend: local-ollama
decision:
  enabled: false
github:
  writes: false
```

These are examples for new setups, not replacements for an existing policy.
Check `REVIEWSENSEI_PROVIDER`/`REVIEWSENSEI_MODEL` overrides, model and
provider compatibility, and source/data handling for both the reviewer and
the optional Decision route. The owner supplies the selected secret:
`OLLAMA_API_KEY`, `OPENROUTER_API_KEY`, or `OPENAI_API_KEY`. Provision only the
selected secret; never use blanket secret inheritance or expose values.

## If the first run does not appear or complete

| Symptom | Check first |
| --- | --- |
| No setup PR | Verify App repository selection, pending owner approval, existing/competing setup PR, and custom caller. Ask the App operator about a gated rollout only if applicable. Do not reinstall to clear an unknown state. |
| No review / skipped plan | Verify the caller on the default branch, review event, automatic review setting, same-repository open non-draft head, and Actions availability. Keep fork guards. |
| Job queued or provider setup stops | Check selected runner label, online/model availability, compatible backend/model, and the presence (not value) of the selected named credential. |
| Read-only summary, no native review | Expected for V6 `github.writes: false`. Change publication policy only with separate authority, not to make a check look green. |
| Admission hold or writer already active | Match the run's repository/head/called ref and diagnostic to the App installation/policy, then inspect the original run. Do not edit approval, recovery, or runner safeguards to work around it. |

Use [First review on GitHub](https://github.com/malsabbagh/review-sensei/blob/fbfb7e628b76a972d50f289207fb1f43bdce1010/docs/installation.md#first-review-on-github)
and [data handling](https://github.com/malsabbagh/review-sensei/blob/fbfb7e628b76a972d50f289207fb1f43bdce1010/docs/data-handling.md)
for this reviewed revision. Use the corresponding upstream sources when the
target runs another qualified revision.
