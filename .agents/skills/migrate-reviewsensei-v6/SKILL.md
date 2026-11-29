---
name: migrate-reviewsensei-v6
description: >-
  Audit and migrate external or third-party GitHub repositories from older
  ReviewSensei workflows (v5/v4) to the official v6 workflow
  (`review-sensei-v6.yml@v6`) by opening reviewable pull requests while
  preserving `.reviewsensei.yml`. Use when asked to upgrade, migrate, or roll out
  ReviewSensei v6 across one or more repositories.
---

# Migrate Repositories to ReviewSensei v6

Use this skill to safely upgrade repositories still calling
`malsabbagh/review-sensei/.github/workflows/review-sensei-run.yml@v5` (or older)
to the official v6 caller defined in
[review-sensei-review-v6.yml](./resources/review-sensei-review-v6.yml).

## Rules

- Always run `--dry-run` first so the set of repositories and any custom
  workflow overrides are visible before creating branches or PRs.
- Only replace `.github/workflows/review-sensei-review.yml`. Leave
  `.reviewsensei.yml`, `.github/workflows/review-sensei-uninstall.yml`, secrets,
  and repository variables untouched.
- Never push directly to default branches and never auto-merge migration PRs
  unless the user explicitly asks to merge them.

## Procedure

1. **Audit target repositories (dry run):**
   Run [migrate_repo_to_v6.py](./scripts/migrate_repo_to_v6.py):
   ```bash
   # Scan all non-archived, non-fork repos under an owner/org:
   python3 .agents/skills/migrate-reviewsensei-v6/scripts/migrate_repo_to_v6.py \
     --scan-owner <owner> --dry-run

   # Or target explicit repositories:
   python3 .agents/skills/migrate-reviewsensei-v6/scripts/migrate_repo_to_v6.py \
     --repo <owner>/<repo-a> --repo <owner>/<repo-b> --dry-run
   ```
   Review any reported runner overrides. The v6 caller selects
   `ubicloud-standard-2` in private repositories owned by `malsabbagh` or
   opted in with the Actions variable `ENABLE_UBICLOUD_HOSTED=true`. Other
   repositories use `ubuntu-latest`.
   Carry any other intended custom hosted label into the migration PR before merging.

2. **Open migration PRs (`--apply`):**
   ```bash
   python3 .agents/skills/migrate-reviewsensei-v6/scripts/migrate_repo_to_v6.py \
     --scan-owner <owner> --apply
   ```
   This creates branch `chore/migrate-reviewsensei-v6`, replaces
   `.github/workflows/review-sensei-review.yml` with
   [review-sensei-review-v6.yml](./resources/review-sensei-review-v6.yml), pushes
   over SSH/HTTPS, and opens a pull request against each repo's default branch.
   Existing open PRs (`open_pr_exists`) or stale unmerged branches
   (`branch_exists_without_pr`) are skipped cleanly without clobbering work.

3. **Verify triggered v6 reviews:**
   Wait or check PR status on the created PRs to confirm `ReviewSensei review`
   runs `review / plan` and `review / v6` against the repository's existing
   `.reviewsensei.yml`, then report the PR links and check statuses to the user.
