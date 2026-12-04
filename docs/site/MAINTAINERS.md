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
4. Leave `qualification` null unless a real hosted run for that exact role and
   destination meets the expected review/decision behavior. Record the adapter,
   model, profile, named credential, workflow commit, configuration digest,
   run and attempt. A successful transport call alone does not qualify a role;
   neither does a replay, mock, local CLI result, or green overall CI.
   Check binding before adding a reference; the validator checks its structure
   and consistency, not the authenticity of external evidence (see
   [#125](https://github.com/malsabbagh/review-sensei/issues/125)). Do not add a
   blanket “supported” badge. Keep source/distribution/hosted/observed facts
   independent and don't infer first-release or deployment history.
5. Run:

   ```bash
   python scripts/validate_site_manifest.py
   python scripts/build_site_pages.py
   python -m unittest tests.test_site_manifest -v
   ```

6. Commit the manifest and regenerated HTML pages together.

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
`schemas/release-provenance.schema.json`. The separate `@v5` workflow channel
remains operator-managed and is not promoted by documentation publication.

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
