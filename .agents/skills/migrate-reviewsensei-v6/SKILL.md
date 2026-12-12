---
name: migrate-reviewsensei-v6
description: >-
  Audit and migrate external or third-party GitHub repositories from older
  ReviewSensei workflows (v5/v4) to the official v6 workflow
  (`review-sensei-v6.yml@v6-stable`) by opening reviewable pull requests while
  preserving `.reviewsensei.yml`. Use when asked to upgrade, migrate, or roll out
  ReviewSensei v6 across one or more repositories.
---

# Migrate Repositories to ReviewSensei v6

Use this skill to safely upgrade repositories still calling
`malsabbagh/review-sensei/.github/workflows/review-sensei-run.yml@v5` (or older)
to the published-only `v6-stable` channel. The script derives the stable
caller from the reviewed [V6 template](./resources/review-sensei-review-v6.yml).
Existing source-built `@v6` callers remain unchanged.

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
   Only exact recognized managed callers are eligible. An edited caller, including
   a custom `hosted_runner`, reports `unmanaged_workflow` and keeps its settings.
   The released v4 caller with its own trigger-runner switch reports
   `manual_runner_migration`. It is not automatically rewritten: v4's switch
   routed only its trigger resolver, but v6's optional `jobs.review.with.hosted_runner`
   in the caller routes both planning and hosted review, which
   receives the configured provider's named credential. Confirm the chosen
   Ubuntu-compatible runner is trusted for both jobs before manually porting
   a literal label or an explicit repository flag and its fallback. Do not add
   any implicit visibility-, owner-, or provider-based runner selection.
   Leaving the input out uses the callable workflow's default; the local
   Ollama review job retains its own runner labels.
   Review any already-open migration proposal before merging; no existing
   branch or pull request is rewritten by this audit.

2. **Open migration PRs (`--apply`):**
   ```bash
   python3 .agents/skills/migrate-reviewsensei-v6/scripts/migrate_repo_to_v6.py \
     --scan-owner <owner> --apply
   ```
   Apply verifies the signed `v6-stable` tag and the callable workflow bytes at its
   peeled source, then checks the cloned caller again before editing.
   This creates branch `chore/migrate-reviewsensei-v6`, replaces
   `.github/workflows/review-sensei-review.yml` with
   the verified stable caller, pushes
   over SSH/HTTPS, and opens a pull request against each repo's default branch.
   Existing open PRs (`open_pr_exists`) or stale unmerged branches
   (`branch_exists_without_pr`) are skipped cleanly without clobbering work.

3. **Verify triggered v6 reviews:**
   Wait or check PR status on the created PRs to confirm `ReviewSensei review`
   runs `review / plan` and `review / v6` against the repository's existing
   `.reviewsensei.yml`, then report the PR links and check statuses to the user.
