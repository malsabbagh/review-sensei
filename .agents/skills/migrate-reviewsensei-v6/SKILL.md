---
name: migrate-reviewsensei-v6
description: >-
  Audit and migrate external or third-party GitHub repositories from legacy
  ReviewSensei workflows (v5/v4) to `review-sensei-v6.yml@v6-stable` using
  paginated discovery and preview-bound apply, opening reviewable pull requests
  while preserving `.reviewsensei.yml`. Use when asked to audit or upgrade
  legacy ReviewSensei callers. Not for local diff reviews or hosted PR triage.
---

# Migrate Repositories to ReviewSensei v6

Use this skill to audit repositories still calling
`malsabbagh/review-sensei/.github/workflows/review-sensei-run.yml@v5` (or older)
and, when explicitly authorized, open reviewable pull requests to the
published-only `v6-stable` channel derived from the bundled
[V6 template](./resources/review-sensei-review-v6.yml) and
[V6 contract](./resources/v6-setup-contract.json). Existing `@v6` and
`@v6-stable` callers remain unchanged.

## When to use / when not to use

Use this skill for requests such as:
- "Audit all repositories under `acme` to see which ones still run ReviewSensei v5."
- "Preview migrating `acme/widgets` and `acme/gadgets` to `v6-stable` without opening any PRs."
- "Apply the approved migration preview in `preview.json` to open v6 migration PRs."

Do not use this skill for:
- "Review my staged local changes before I commit." (local workstation diff review)
- "Why is PR #42 still blocked by ReviewSensei on GitHub?" (hosted PR triage and recovery)
- "Install the ReviewSensei GitHub App on a brand-new repository." (new App onboarding)
- "Merge all open migration PRs." (PR merge / repository administration)

## Before you start

Verify the required tools before running the helper:

```bash
python3 --version
git --version
gh --version
gh auth status
```

- Requires Python 3.11+, `git`, and `gh` (for live GitHub access; offline tests
  use a recording fake `gh` on `PATH`). No `review-sensei` Python install,
  source checkout, or companion skill is required.
- If `python3`, `git`, or `gh` is missing, or `gh auth status` fails for a live
  request, stop with zero unintended work and report the exact prerequisite.

## Effects and permissions

| Operation | Reads | Writes | Network / external effect | Explicit permission needed |
| --- | --- | --- | --- | --- |
| `--dry-run` (default) | GitHub API (paginated repos, workflow/config/uninstall files, open PRs) | Optional `--preview-output` JSON file only | GitHub read API | Existing read access |
| `--apply --from-preview <file>` | GitHub API + signed `v6-stable` tag + clone | Temp clone, remote branch `chore/migrate-reviewsensei-v6`, GitHub PR | Git clone/push + GitHub PR create | Yes, explicit authorization for the previewed subset |
| `--apply` (without `--from-preview`) | Rejected before any GitHub/Git call | None (nonzero exit) | None | Not allowed |
| Merging PRs / changing secrets or `.reviewsensei.yml` | N/A | Forbidden by this skill | N/A | Never performed by this skill |

## Workflow

1. **Preview first (dry-run is default).** Run
   [migrate_repo_to_v6.py](./scripts/migrate_repo_to_v6.py) with `--dry-run`
   and `--preview-output` so every visible page is enumerated, deduplicated,
   filtered, and recorded with stable repository IDs, default branches, caller
   hashes, and intended replacement hash.

   **Owner-wide preview and matching apply:**
   ```bash
   python3 .agents/skills/migrate-reviewsensei-v6/scripts/migrate_repo_to_v6.py \
     --scan-owner <owner> --dry-run --preview-output /tmp/v6-preview.json

   # After reviewing /tmp/v6-preview.json and receiving explicit authorization:
   python3 .agents/skills/migrate-reviewsensei-v6/scripts/migrate_repo_to_v6.py \
     --scan-owner <owner> --apply --from-preview /tmp/v6-preview.json
   ```

   **Explicit repository preview and matching apply:**
   ```bash
   python3 .agents/skills/migrate-reviewsensei-v6/scripts/migrate_repo_to_v6.py \
     --repo <owner>/<repo-a> --repo <owner>/<repo-b> --dry-run --preview-output /tmp/v6-preview.json

   # After reviewing /tmp/v6-preview.json and receiving explicit authorization:
   python3 .agents/skills/migrate-reviewsensei-v6/scripts/migrate_repo_to_v6.py \
     --repo <owner>/<repo-a> --repo <owner>/<repo-b> --apply --from-preview /tmp/v6-preview.json
   ```

2. **Review exclusions and statuses.**
   - Discovery enumerates all visible pages (`orgs/<owner>/repos` then
     `users/<owner>/repos`), deduplicates by repository ID/slug, and reports
     totals for visible, eligible, duplicates, archived, forks, self, and
     missing default branch. Note that visibility is bounded by the
     authenticated `gh` token.
   - Only exact recognized managed predecessors report `ready_to_migrate`.
   - Customized callers (including custom `hosted_runner`) report
     `unmanaged_workflow` and are left untouched.
   - The released v4 trigger-runner switch reports `manual_runner_migration`
     and is not rewritten automatically; port `with.hosted_runner` manually
     only after confirming the runner is trusted for both planning and hosted
     review.
   - Existing open PRs (`open_pr_exists`) or unmerged branches
     (`branch_exists_without_pr`) are skipped without clobbering work.
3. **Apply only within the approved preview.**
   - Every `--apply` invocation requires `--from-preview <file>` (for both
     `--scan-owner` and `--repo`); omitting it fails immediately with a nonzero
     exit before any GitHub or Git call.
   - Preview loading strictly rejects missing, unreadable, or invalid JSON,
     wrong `schema_version`, missing/empty/mismatched `branch`,
     missing/invalid/mismatched `target_caller_sha256`, non-list or malformed
     `targets`, conflicting duplicate repository entries, and incomplete
     `ready_to_migrate` entries (missing `default_branch` or `caller_sha256`).
   - Explicit `--repo` previews query `databaseId` (with `gh api repos/<slug>`
     fallback) so `repo_id` is recorded when available.
   - `--apply --from-preview` revalidates repository identity (failing closed
     if the preview recorded `repo_id` and live is missing or differs), default
     branch, caller hash, replacement caller hash, and the signed `v6-stable`
     tag + callable workflow bytes before cloning or pushing.
   - Mixed selectors (`--scan-owner` + `--repo` + `--apply --from-preview`)
     never expand the approved preview subset: any target absent from the
     preview reports `unapproved_target` (zero writes), and any target whose
     identity, default branch, or caller changed reports `stale_preview` (zero
     writes; reinspect first).
   - Human output prints a `# summary total=...` breakdown matching `--json`
     and explicitly reports the omitted `no_workflow` count for `--scan-owner`.
   - Only `.github/workflows/review-sensei-review.yml` is edited on branch
     `chore/migrate-reviewsensei-v6`; `.reviewsensei.yml`, uninstall workflow,
     secrets, and variables are preserved untouched. Never push to default
     branches and never auto-merge PRs.

## Stop conditions

Stop and report without applying writes when:
- `--apply` is invoked without `--from-preview <file>` (exit `2`).
- Any discovery page fails, returns invalid JSON, or contains conflicting
  duplicates (`incomplete discovery`, exit `1`).
- The preview file is missing, unreadable, invalid, has conflicting
  duplicates, has a mismatched `--branch`, or has a mismatched
  `target_caller_sha256` (exit `1`).
- Signed `v6-stable` tag or callable workflow verification fails (`apply_error`).
- A target reports `unapproved_target`, `stale_preview`, `unmanaged_workflow`,
  `manual_runner_migration`, `open_pr_exists`, or `branch_exists_without_pr`.

## Failure handling and recovery

- **Uncertain push or PR creation:** if `git push` fails due to a race, the
  script reports `branch_exists_without_pr` without force-pushing. If
  `gh pr create` returns empty stdout, the script queries `gh pr list` to
  reconcile the PR URL; if `gh pr create` fails, it reports `pr_create_failed`
  and exits `1` so the operator can inspect the pushed branch before retrying.
- **Restart / repeat:** rerunning `--dry-run` is always safe and makes zero
  writes. Rerunning `--apply --from-preview` skips repositories that now have
  `open_pr_exists` or `already_v6` without clobbering branches.

## Examples

Offline self-contained examples using a recording fake `gh` live in
[Examples](references/examples.md).

## Install, update, remove

See [Install, update, remove](references/install.md) for copying this single
folder from a reviewed commit SHA without overwriting custom copies.
