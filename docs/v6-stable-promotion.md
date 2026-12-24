# Release Marshal: promote the published V6 pair

This is the operator procedure for [ADR 0148](adr/0148-v6-stable-release-channel.md).
It is separate from [package publication](releasing.md#published-only-v6-stable-channel)
and the source-built `v6` tag. A merged PR, a successful publisher, an automatic
preflight, or a dry run does **not** authorize moving a tag or enabling the App.

## Before signing

1. Select the latest protected-main Marshal preparation that published **both**
   Python packages. Record the exact generated commit and signed core tag.
   A newer preparation supersedes this one, even if it was hosted-only. A
   docs-only update to main does not select a new package. Both signed immutable
   tags must resolve to the chosen commit. Do not use a historical release that
   lacks the stable loader or the `--stable-published` qualification contract.
2. Record the current **annotated object**, not its peeled source, for
   `refs/tags/v6-stable`. Preserve the signed object and its successful smoke
   receipt for rollback. Use the literal `absent` only for first publication
   after confirming the ref is missing. An authentication or timeout failure
   does not prove absence.
3. In the [fixed public canary](https://github.com/malsabbagh/review-sensei-stable-canary),
   have an authorized operator configure the caller at the **signed core tag**.
   The existing qualification capability must be available. Use two open,
   same-repo PRs against the same main base. Each adds only `duration.py` with
   the fixture from `scripts/qualify_v6_stable_canary.py`: hours multiplied by
   3600 (clean) or 60 (known defect). Record the PR number and latest
   pull-request workflow run ID for each. Require exact-head native App reviews
   of `APPROVED` and `CHANGES_REQUESTED`, respectively. A failed job alone is
   not a required-fix verdict. The canary must retain the package receipt for
   each run. Cross-repository read access is not proven by offline tests.
   If the release jobs cannot read the canary APIs or archives, hold;
   do not add credentials, waive proof or grant the canary write access.
4. Confirm consumer compatibility and any required writer drainage. Arrange for
   the canary operator to switch the caller and refresh both PRs immediately
   after signed readback. The workflow does **not** write to the canary.

## Automated post-publication promotion

`promote-v6-stable.yml` runs automatically on `workflow_run` when either
`Release` or `Release review-sensei-github` completes on a verified signed
release tag, and remains available via `workflow_dispatch` (either one-click
with defaults or with explicit run IDs for manual recovery).

Credential isolation is enforced across six jobs:

1. `resolve` (read-only, no secrets): verifies the latest paired Marshal
   preparation commit, checks whether both Python packages are published on
   PyPI (exiting cleanly if only the first publisher finished), resolves the
   current `v6-stable` object lease (or `absent`), and discovers the unique
   open clean (`3600`) and required-fix (`60`) synthetic PRs in
   `malsabbagh/review-sensei-stable-canary`. An automatic run makes up to
   three observations 15 seconds apart if the other publisher is absent
   or still running, or PyPI returns 404 for the exact release metadata.
   If that condition persists, the run reports `awaiting-paired-publication`
   and leaves promotion disabled. A failed publisher, changed identity or
   invalid release evidence stops the run with an error.
2. `canary-pre` (`environment: stable-canary-driver`): uses a fine-grained
   PAT (`STABLE_CANARY_PAT` secret) — or optionally a separate canary-only
   GitHub App (`STABLE_CANARY_APP_*`) — scoped strictly to
   `malsabbagh/review-sensei-stable-canary` (never write access to
   `review-sensei`), switches the canary caller to the signed core release tag,
   records active ReviewSensei approval IDs on the clean PR and refreshes
   each fixture branch with `--force-with-lease`. After each push, the driver
   checks the exact remote branch before and after reading the open PR. It
   waits up to 30 seconds only when the PR still shows the previous commit.
   A changed branch, different commit or invalid PR stops the refresh. A
   timeout holds the run without repeating the push. Once the clean PR shows
   the pushed commit, the driver reads all review pages again,
   even if there were no prior approvals. An unexpected approval on an
   older commit stops the refresh before any dismissal. GitHub can update
   an old review's REST `commit_id` after a push. Before each dismissal the
   driver checks all pages against the pre-push review IDs, submission times
   and exact v6 approval bodies. It verifies the App login `reviewsensei[bot]`,
   bot type and numeric user ID, the repository, PR, full approved commit and
   payload digest. Only the REST commit may change, and only to the pushed
   head. An approval bound to that new head is never a retirement target.
   The driver rechecks all pages after each dismissal. It requires the dismissed
   ID to remain visible with the original bot identity, submission time and
   approval marker. Missing or changed evidence stops the run before any
   further dismissal. A rejected push leaves
   prior approvals intact. A timeout stops the run without retrying the write.
   Qualification requires both the approval marker and REST commit to match
   the exact head, with a submission time inside the current workflow run.
   The required-fix PR gets the same branch and head checks. The driver
   never snapshots or dismisses approvals on that PR. Qualification checks
   the native App verdict on the exact new head of each PR.
   The driver waits for both fresh `pull_request` runs
   to complete. Release Marshal credentials and signing keys are not present in this job.
3. `preflight` (read-only, no secrets): runs `promote_v6_stable.py preflight`
   to verify PyPI provenance, installed wheel behavior, exact fixture diffs,
   package receipts, and native `APPROVED` / `CHANGES_REQUESTED` verdicts.
4. `sign` (`environment: release-docs-main`): gated on
   `vars.V6_STABLE_AUTO_PROMOTION == 'true'` for `workflow_run` (or explicit
   `inputs.promote: true` for `workflow_dispatch`). Signs and lease-pushes
   `refs/tags/v6-stable` using only the existing Release Marshal App and GPG
   key; canary driver secrets are not present in this job.
5. `canary-post` (`environment: stable-canary-driver`): after verified signed
   readback, switches the canary caller back to `@v6-stable` and repeats
   the same leased refresh and prior approval checks. Fresh reviews are
   excluded by the pre-push ID list. If the head changes or GitHub cannot
   confirm dismissal, stop and reconcile the canary before continuing.
6. `smoke` (read-only, no secrets): polls for both fresh post-promotion
   `@v6-stable` runs and verifies their native verdicts and wheel receipts.

### One-time activation

1. Create a **fine-grained PAT**. Under **Only select repositories**, choose
   `malsabbagh/review-sensei-stable-canary` alone. The operator must check
   that no other public repository is selected. Grant these permissions:
   `Contents: Read & write`, `Workflows: Read & write`,
   `Pull requests: Read & write`, and `Metadata: Read`.
   *(Alternatively, create a GitHub App installed only on
   `malsabbagh/review-sensei-stable-canary` with the same permissions plus
   `Actions: Read`, and set `STABLE_CANARY_APP_CLIENT_ID` /
   `STABLE_CANARY_APP_PRIVATE_KEY`.)*
2. Create the `stable-canary-driver` GitHub Environment in
   `malsabbagh/review-sensei` (restricted to `main`) and add the
   `STABLE_CANARY_PAT` environment **secret** containing that fine-grained PAT.
   *(Fine-grained PAT validation checks the `github_pat_` prefix, absence of
   `X-OAuth-Scopes`, canary write permission, and zero private-repo visibility,
   since GitHub returns public owner repos on `/user/repos`. Explicit grants to
   a second public repository cannot be detected via the GitHub API and remain
   an operator responsibility; GitHub App mode enforces exact single-repo
   installation via `GET /installation/repositories`.)*
3. Set repository variable `V6_STABLE_AUTO_PROMOTION=true` in
   `malsabbagh/review-sensei` once ready for automatic `v6-stable` signing
   after both PyPI releases and pre-promotion canary checks pass. Keep it
   unset or `false` to run automated preflight without moving `v6-stable`.

## Dispatch and confirm (manual override or dry run)

The owner dispatches `promote-v6-stable.yml` from protected main. Start with
the default read-only mode, using public identifiers only:

```sh
gh workflow run promote-v6-stable.yml --repo malsabbagh/review-sensei --ref main \
  -f release_tag="$signed_core_tag" -f source_sha="$prepared_sha" \
  -f old_stable_object="$previous_stable_object" \
  -f clean_pr="$clean_pr" -f clean_run="$clean_run" \
  -f required_pr="$required_pr" -f required_run="$required_run" \
  -f promote=false
```

Inspect `stable-admission-<run ID>`: it includes both publisher attempts,
the signed immutable tag objects, distribution identities, exact CI attempt,
native reviews, canary artifact IDs/digests, prior stable identity and installed
CLI summary. After separate authorization, dispatch a **new** run with the
same checked inputs and `promote=true`. This repeats all proof; it never
accepts an uploaded receipt or a dry-run ID as authority.

Preflight validates the latest protected-main preparation and both immutable
signed tags before materializing the release in an isolated worktree. It does
not set up a shared dependency cache. The signing job checks out only the
reviewed main workflow commit. It uses the existing Release Marshal App and key
to sign the authorized Git object in a fresh bare repository, never to run
release scripts or build dependencies. Before the one fixed-target
leased push it rechecks public identities against the read-only admission,
including current main, signed tags, both publishers, the latest PR runs and
native verdicts. The annotation records the admission SHA-256 and prior object.
The push cannot substitute a different prior object. GitHub has no atomic
transaction across all these reads; verify the remote signed object and commit
even after a failed or ambiguous push. Do not retry the write blindly.

## Post-promotion smoke and rollback

A successful signing job means **awaiting smoke**, not production readiness.
After its readback timestamp, switch the canary caller on main to
`review-sensei-v6.yml@v6-stable`. Update the **same two PRs** onto that base
without changing their fixture contents, producing two fresh pull-request
runs. The read-only smoke job polls up to 45 times at 30-second intervals,
bounded by its 35-minute job limit. Both newer runs must use the promoted
signed object or its verified commit, install the original verified wheel pair,
and produce the two expected fresh native reviews. The
`stable-smoke-<run ID>` artifact records the result. Neither pre-move runs nor
reruns of those IDs count. Keep the App default disabled until smoke passes.
This workflow changes no deployment, flag, existing caller or Python release.

If smoke fails or times out, the tag may already have moved. Stop rollout,
preserve the receipts and inspect the live signed object before any recovery.
For a delayed canary, run the existing read-only stable qualification in
`promoted` mode with both fresh runs, verify their creation after the recorded
readback and compare the exact object and publication to the original evidence.
Never repeat signing as a smoke retry.

Rollback requires a separately authorized operator. Reverify the saved prior
signed object, source, wheel availability, provenance and prior smoke. Restore
**that object only**, leasing against the failed promotion's exact object, not
a recently reread unknown value. From the trusted checkout retaining both
objects, after explicit authorization:

```bash
[[ "$failed_object" =~ ^[0-9a-f]{40}$ && "$saved_previous_object" =~ ^[0-9a-f]{40}$ ]] || exit 1
git cat-file -e "$failed_object^{tag}" && git cat-file -e "$saved_previous_object^{tag}" || exit 1
git push --force-with-lease="refs/tags/v6-stable:$failed_object" \
  https://github.com/malsabbagh/review-sensei.git "$saved_previous_object:refs/tags/v6-stable"
```

Stop on any lease mismatch. Verify GitHub's signed object and source readback
and repeat both fresh canaries against the restored release. If no previous
qualified object exists, keep activation disabled and prepare a corrected
release. No automatic deletion, rollback, bare-`v6` change or source fallback
is part of this procedure.
