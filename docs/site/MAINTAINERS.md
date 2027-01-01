# Site manifest maintainers

The public site provider matrix and release facts are generated from a single
validated manifest. Keep documentation honest and release-aware by updating the
manifest whenever provider or release boundaries change.

## Files

| Path | Purpose |
| --- | --- |
| `docs/site/data/site-manifest.json` | Source of truth for provider labels and release facts |
| `docs/site/schemas/site-manifest.schema.json` | JSON Schema for the manifest |
| `scripts/validate_site_manifest.py` | Schema, evidence, version, and registry checks |
| `scripts/site_claim_evidence.py`, `scripts/site_evidence/` | Offline validation of a separately reviewed cutoff and its original public evidence |
| `scripts/build_site_pages.py` | Generates `providers/index.html` and `releases/index.html` |

For a change to the setup routes, run the [onboarding browser regression](../../tests/site-browser/README.md) in addition to the source-site tests. It covers the static page without scripting, keyboard and touch navigation, fragment links and clipboard behavior, without a live App installation.

## Update checklist

1. Add one row per provider route and role. A primary reviewer generates findings;
   a decision adapter evaluates candidates and is always opt-in. Record the
   model, named profile (null for explicit configuration), destination, credential **name** (never the key), and limitation.
   `source_path` refers to the adapter in the inspected source commit; null means unknown.
2. Schema 2 replaces `status_labels`, `engine_support` and `workflow_support`. In the
   existing manifest, `support_snapshot` pins the source SHA, core wheel filename,
   version and SHA-256, and the signed workflow's tag object and peeled commit.
   Either release identity may be null when unverified; leave all dependent
   status cells unverified in that case. Keep this separate from `release_facts`:
   a site/package version is not a qualification, a first-available release,
   or a tag promotion.
3. Inspect the actual wheel from the official versioned package index, compare
   its SHA-256, then inspect the adapter/registry and endpoint **for that role**.
   Mark `wheel_contains_route` true, false (inspected and absent), or null (unverified).
   Inspect the signed tag's exact workflow and frozen routing/secret policy
   before setting `hosted_route` to eligible or not-routed. Use unverified
   otherwise. See `src/review_sensei/providers/{registry,profiles,decision}.py`,
   `src/review_sensei/decision_configuration.py`, `docs/review-decisions.md` and
   the pinned workflow for these distinct registries and policy. Neither
   presence nor eligibility promises a model is available.
4. An observed deployment is a stronger claim than a signed route. Leave
   `deployment` absent/null unless a retained **installed** run identifies the
   role, adapter, model, destination, credential **name**, workflow commit,
   caller bytes, run/attempt, configuration digest and exact Worker version.
   Leave `qualification` null unless independent quality evidence additionally
   matches that deployment. A transport call, fixture, local review, or green
   job alone establishes neither.
5. Run from the repo root:

   ```sh
   python scripts/validate_site_manifest.py
   python scripts/build_site_pages.py
   python scripts/build_site_pages.py --check
   python -m unittest tests.workflows_and_release.test_site_manifest tests.workflows_and_release.test_site_claim_evidence
   ```

6. Commit the manifest and regenerated HTML together. A mismatch is an error;
   missing evidence can be represented honestly using unverified states.

### Provider evidence reviewed on 2026-12-26

| Claim | Previous snapshot | Verified snapshot |
| --- | --- | --- |
| Published core and adapter source | 0.9.9 at `939f67c8` | [0.9.11](https://github.com/malsabbagh/review-sensei/actions/runs/51727592400) at [`59cf44a6`](https://github.com/malsabbagh/review-sensei/tree/59cf44a6f81f4acc7562854a38fc4ac82219684d), with all ten primary and Decision routes present |
| Signed `@v6` workflow | `939f67c8` | [`b4022cce`](https://github.com/malsabbagh/review-sensei/actions/runs/51841486320), two local runner plans, six hosted runner plans and both Gemini roles refused |
| Observed installation and hosted quality | Unverified | Unverified for every role |

The wheel attestation binds the core to `59cf44a6`. The manifest uses that
commit for `support_snapshot.source_commit` and the adapter source links.
The two workflow channels have separate tag objects.

| Channel | Signed tag object | Commit and use |
| --- | --- | --- |
| Production `@v6-stable` | [`db4b2a5d`](https://api.github.com/repos/malsabbagh/review-sensei/git/tags/db4b2a5d12c9d210bdb9f8c0a3c5de70411079e0) | `59cf44a6` runs the published pair |
| Source-built `@v6` | [`a63e1440`](https://api.github.com/repos/malsabbagh/review-sensei/git/tags/a63e14403218c2a8dc435c08787ca0e99ed4f404) | `b4022cce` supplies the workflow YAML for the signed workflow column |

Only the `@v6` row supplies `support_snapshot.workflow.tag_object` and
`support_snapshot.workflow.commit`. Check both against `gate.json`.
The production pair includes [`review-sensei-github` 0.3.46](https://github.com/malsabbagh/review-sensei/actions/runs/51727596508)
with wheel SHA-256 `37669013e8e56ad896d7b25667f4bd797047fa044295df49b3205c2d97ecdebe`.
The installed pair and the source build gave the same result for each
configuration with an empty environment. No live provider ran.
Deployment verification remains in
[#126](https://github.com/malsabbagh/review-sensei/issues/126) and
[#130](https://github.com/malsabbagh/review-sensei/issues/130).

### Updating or rolling back support evidence

A normal build is offline: the manifest cannot choose the trusted digest, a
filesystem path, or an external URL. A maintainer explicitly reviews new external
records **before** changing the cutoff in `scripts/site_evidence/cutoff.json`
and its SHA-256 in `scripts/site_claim_evidence.py`. Hashing a draft manifest,
re-pinning a failed check, or copying a green job URL is not this process.

* Get the core wheel from the [versioned PyPI index](https://pypi.org/pypi/review-sensei/0.9.11/json),
  compare its SHA-256 with the index and verify the release workflow subject,
  source and signer. Use the following command for the December 26 snapshot.
  Verify the source and run independently for each new release.

  ```sh
  gh attestation verify review_sensei-0.9.11-py3-none-any.whl \
    --bundle scripts/site_evidence/wheel.sigstore.json \
    --repo malsabbagh/review-sensei --source-ref refs/tags/v0.9.11 \
    --signer-workflow malsabbagh/review-sensei/.github/workflows/release.yml \
    --source-digest 59cf44a6f81f4acc7562854a38fc4ac82219684d --deny-self-hosted-runners
  ```

  For a new release obtain a newly verified attestation bundle and inspect
  `review_sensei/providers/registry.py` and `providers/decision.py` **inside
  the wheel** for separately registered role adapters. Retain the original
  Sigstore bundle; routine validation checks its pinned bytes and the subject,
  workflow, release run and source in its signed statement. Signature
  verification happens at cutoff admission, not on every PR.
* Download artifact `17870491733` from the [signed workflow validation](https://github.com/malsabbagh/review-sensei/actions/runs/51841486320).
  Compare the archive SHA-256 with the digest from GitHub's artifacts API
  and retain the original `gate.json`.
  Require an object-bound signed tag, peeled commit, and passing data-only
  caller check. Compare the two YAML files at that commit with
  `source_data_sha256`. In an isolated checkout at that SHA, run
  `plan_hosted_execution` with an empty environment for each role and configuration.
  Check its runner, model, key name and endpoint against the corresponding
  signed profile/decision adapter and caller secret inputs. Capture refusals
  as `not-routed`, not as a deployment. This procedure does not invoke models.
* **Installed deployment / qualification:** retain sanitized receipts and original
  report bytes under `scripts/site_evidence/<sha256>.json`; put their independently
  obtained digests and expected identities in the cutoff, not the public manifest.
  A receipt must come from the installed run and match the trusted deployment,
  including the actual Worker UUID. For OpenRouter primary, the existing checked
  quality loader must accept the retained original reports with distinct live
  invocation IDs, expected model, upstream, endpoint, routing policy, configuration,
  engine, prompt, corpus, evaluation time and reproducibility settings.
  Only this role currently has a website quality verifier; other roles remain
  unverified until an appropriate checked loader exists. Neither [a fixture](../../tests/test_site_claim_evidence.py)
  nor another model's success is a deployable observation. Never commit
  credentials, source payloads or unredacted provider output.
* **Rollback:** remove the unsupported observation(s); use null for wheel
  evidence and `unverified` for workflow evidence that cannot be substantiated.
  Keep any *independently* proven weaker facts. Regenerate and run the commands
  above. Revert the cutoff as well if the original evidence was wrong. This
  changes the site source, not a tag, Worker, release or deployed Pages site.

CI validates the manifest and checks that committed HTML matches the manifest in
the `Schemas and Action pins` job. These are reviewable source files, including
on `main` when it contains work for a future release. Merging a docs change does
not publish it immediately.

Starting with **v0.6.17**, `Release` builds the site from the exact release event
SHA, validates the tag against Python/npm/changelog and the site manifest,
checks the committed generated pages, and confirms the annotated tag's GitHub
signature verification and commit identity. It stages generated pages in an
artifact without changing tracked files. Public documentation and example
source links are pinned to that SHA; unversioned current pip installation snippets are
pinned to that release version. Every HTML page shows the cutoff and links to
`data/release-provenance.json`, whose schema lives at
`schemas/release-provenance.schema.json`. New builds record `v6-stable` as the
published workflow channel. Existing `v5` provenance and its generated index
remain verifiable. The source-built `@v6` channel follows qualified main.
Documentation publication does not move either tag. Keep historical provider
support evidence pinned to the workflow that was actually tested.

Current installation snippets are explicitly delimited by paired HTML comments
`<!-- release-installation:NAME:start -->` and
`<!-- release-installation:NAME:end -->`. The reviewed target names/pages live
in `INSTALLATION_TARGETS` in `scripts/release_docs.py`. Keep the markers narrow:
one current command, command group or release heading, including the home CLI
command's JS string. Missing, nested, duplicated or mismatched targets fail the
tag build. Add new current targets and their markers together in a reviewed PR.
Only those spans are version-rewritten and validated. Historical examples and
prose outside them retain their original version references, even on the same
page; an archived page must not be added as a current-installation target.

Pages consumes only the static artifact after the entire `Release` run succeeds,
including Python, npm and GitHub publication. Its trusted main-branch helper
rechecks the run, jobs, tag signature/object/SHA, source ancestry, stable GitHub
release and artifact inventory. It never executes a downloaded artifact or
checks out released code in the job granted Pages/OIDC permissions. After
environment approval, that job uses the pinned trusted default-branch helper
to recheck the cutoff and newer-release high-water mark immediately before
deploying. Main and
released docs may intentionally differ: provider facts on the site describe
the explicitly recorded evidence cutoffs, not a claim that every role is qualified.

See [the release docs procedure](../releasing.md#tag-driven-documentation-starting-with-0617)
for bootstrap, retry, supersession, historical snapshots and rollback policy.

Before tagging, the owner-dispatched preparation workflow generates aligned
Python/npm/changelog/current-installation/source-site files and commits one
explicitly allowlisted payload to main. Full exact-head CI precedes the owner
or explicitly opted-in dedicated-key signed tag, and Release re-verifies its generation receipt before all builds.
The App can update only those preparation files and the separate released snapshot
through the reviewed workflows; GitHub itself does not enforce a file-path scope.

The post-tag writeback job also maintains the complete generated snapshot under
`docs/releases/latest/` and its `docs/releases/latest.md` index on main. It uses
fresh-main, non-force integration and no per-release docs PR. The source site
version/pins/pages are prepared before package builds; final tag/run provenance
and immutable source links are generated in the staging copy. A dedicated repository-only App has an explicitly
approved exception only for the isolated main PR rule; deletion, non-force and
linear-history protections retain no App exception. Its environment key is
main-only, and ordinary source PR requirements remain unchanged. Complete
`docs/release-docs-bot.md` and the real App readiness probe before first use;
keep 0.6.17 held until that succeeds and the generated main commit passes exact
CI. PR #226 remains an unmerged comparison reference.

Dedicated release signing is described in `docs/release-signing.md` and ADR 0068.
The user runs credential setup; npm/PyPI retain separate owner approvals, which
authorize publication and do not cryptographically sign a tag. No automatic
key setup, signing dispatch, tag bypass or channel promotion occurs on merge.
