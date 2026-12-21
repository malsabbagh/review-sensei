---
name: github-reviewsensei
description: >-
  Inspect, diagnose, and recover ReviewSensei GitHub App and V6 Actions
  pull-request reviews, or prepare a V6 caller setup, while keeping triage
  strictly read-only by default. Use when asked why a PR is blocked, how to
  recover a partial or held hosted review, or how to onboard a repository to
  V6. Not for local workstation diff reviews or multi-repo v5-to-v6 migration.
---

# GitHub ReviewSensei

Use this skill for ReviewSensei GitHub App setup, hosted V6 PR triage, and
explicitly authorized V6 recovery. A diagnostic question alone must cause zero
writes, zero comments, zero workflow dispatches, zero new analysis, and zero
configuration or source edits.

## When to use / when not to use

Use this skill for requests such as:
- "Why is PR #42 still blocked by ReviewSensei?"
- "Inspect the ReviewSensei check, native review, and Actions run for PR #42 and tell me the safe next step."
- "Prepare a read-only V6 caller setup check for this repository."
- "I explicitly authorize posting `@reviewsensei verify` on PR #42 after checking the current head."

Do not use this skill for:
- "Review my staged local changes before I commit." (local workstation diff review)
- "Migrate all 120 repositories in our org from ReviewSensei v5 to v6." (multi-repo workflow migration)
- "Fix the bug reported on PR #42 and push a commit." (code repair task, separate from hosted triage)
- "Merge PR #42 now that CI is green." (PR merge / repository administration)

## Before you start

Determine which tools are needed for the requested job:
- **Offline triage from supplied evidence:** no GitHub token or extra package
  is required; inspect the supplied PR, check, review, and run records directly.
- **Live read-only GitHub inspection:** requires `gh` with existing read
  access to the target repository (`gh --version`, `gh auth status`). If `gh`
  is missing or unauthenticated, stop with zero writes and ask for either read
  access or exported PR/check/review/run JSON.
- **Local caller contract check (`setup --check` / `setup --diff`):** requires
  both `review-sensei` and the matching `review-sensei-github` adapter:
  ```bash
  review-sensei --version
  python3 -c 'import importlib.metadata as m; print(m.version("review-sensei-github"))'
  review-sensei-github setup --check --public-workflow-tag v6-stable --json
  ```
  If `review-sensei-github` is missing, stop with zero unintended work and
  point to [Install, update, remove](references/install.md).

## Effects and permissions

| Operation | Reads | Writes | Network / external effect | Explicit permission needed |
| --- | --- | --- | --- | --- |
| Triage supplied PR/check/review/run records | Supplied files | None | None | No |
| `gh api` read-only PR / check / review / run inspection | GitHub API (read) | None | GitHub read API | Existing read access |
| `review-sensei-github setup --check` / `--diff` | Local caller workflow | None | None | No |
| `review-sensei config show --explain` | Local `.reviewsensei.yml` | None | None | No |
| Post `@reviewsensei review status` | PR ledger (bot) | PR comment + bot reply | GitHub write | Yes (even a status comment is a write) |
| Post `@reviewsensei verify` | PR ledger + native gates | PR comment; may update check/threads/approval or start fresh analysis if incomplete | GitHub write + possible inference | Yes |
| Post `@reviewsensei review remaining commit <sha>` | Authenticated pending text coverage | PR comment + bounded remaining inference + publication | GitHub write + inference | Yes |
| Post `@reviewsensei review pause` / `review continue` | PR ledger | PR comment + pause state (and review trigger if incomplete) | GitHub write + possible inference | Yes |
| Post `@reviewsensei rescan commit <sha>` | Full current PR snapshot | PR comment + full fresh bounded review | GitHub write + inference | Yes |
| Post `@reviewsensei reassess finding <id> commit <sha>` | Exact finding + current diff | PR comment + targeted reassessment | GitHub write + inference | Yes |
| Post `@reviewsensei override <id> acceptable risk` | Current head + finding IDs (max 10) | PR comment + maintainer risk disposition | GitHub write (maintainer/admin human only) | Yes |
| Re-run throttled `review / v6` job | Saved complete checkpoint | Replays delivery/reconciliation on original workflow SHA | GitHub Actions rerun | Yes |
| Edit source code / push / open caller PR | Local repo | Worktree / branch / PR | Git push / PR write | Yes, separate repair or setup request |

## Workflow

1. **Identify the actual installation.** Inspect the trusted default-branch
   caller, its `uses:` ref (`@v6-stable` published-only vs `@v6` source-built),
   effective `.reviewsensei.yml`, and the resolved reusable workflow commit in
   the relevant run attempt. A moving tag or green Actions job alone never
   proves the native verdict. If the caller is legacy (v5/v4), stop this V6
   procedure—migration is a separate decision.
2. **Choose the path:**
   - App onboarding, manual V6 caller, custom hosted runner, or skipped first
     review: read [Setup and first review](references/setup.md).
   - PR triage, command grammar, recovery, and exact-head verdict verification:
     read [Commands and verdicts](references/commands.md).
3. **Triage read-only first.** Check the exact PR head SHA, draft state,
   active writer/run, authoritative App-owned `ReviewSensei` check on that SHA,
   native App `APPROVED` review on that SHA (when required), open blocking
   findings, pending human decisions, coverage/media holds, and unresolved
   threads. If replacement evidence arrives on a new head SHA, invalidate prior
   conclusions immediately.
4. **Stop after reporting unless action was explicitly requested.** Present
   observed evidence, remaining work, and the single safe next step. Do not
   edit code, post comments, dispatch workflows, approve, or merge.
5. **For explicitly requested recovery:** recheck the current head SHA,
   caller/workflow operation support, actor authority, and active writers before
   posting one bounded command. Reconcile uncertain or lost responses before any
   retry; never start a second writer, duplicate a command, reset limits, or
   invent approval.

## Stop conditions

Stop at inspection and report the exact hold when:
- Operation support or the resolved reusable workflow commit is unknown.
- The caller on the default branch is a legacy v5/v4 workflow.
- An active writer/run is already in progress for the PR.
- The PR head moved since the evidence was gathered.
- A write response was lost or outcome is uncertain (reconcile readback first).
- The user asked a diagnostic question without authorizing writes or repairs.

## Failure handling and recovery

- Distinguish **publication/delivery recovery** (e.g., throttled delivery of a
  saved complete result via **Re-run job** at the stated UTC time, or
  `@reviewsensei verify` on an authenticated complete review) from **new
  inference** (`review remaining`, `rescan`, or `verify` when complete evidence
  is missing).
- Preserve all original App comments, markers, holds, call accounting, and
  native receipts. Never delete comments, reset ledgers, or broaden tokens.
- Keep targeted reassessment, human risk acceptance (`override`), media
  acknowledgement, and native approval separate. No automatic merge or approval.

## Examples

Offline triage and recovery simulation examples using bundled synthetic GitHub
records and a recording substitute live in [Examples](references/examples.md).

## Install, update, remove

See [Install, update, remove](references/install.md) for copying this single
folder from a reviewed commit SHA without overwriting custom copies.
