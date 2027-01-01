---
name: local-reviewsensei
description: >-
  Diagnose local ReviewSensei setup, inspect exact unified-diff inventories
  offline, and run bounded one-shot local diff reviews without modifying source
  files or GitHub state. Use when asked to review a branch, staged changes,
  unstaged changes, or a supplied patch locally. Not for GitHub App setup,
  hosted PR recovery, or workflow migration.
---

# Local ReviewSensei

Run from the repository being reviewed, using the installed `review-sensei` CLI
and Git. A ReviewSensei source checkout, GitHub adapter, or companion skill is
not required. A local one-shot review never publishes a native GitHub review
and never edits source files unless repair is separately requested.

## When to use / when not to use

Use this skill for requests such as:
- "Review my staged changes before I commit."
- "Check my current branch against `origin/main` with ReviewSensei and report findings."
- "Inspect the exact file and hunk inventory of `candidate.patch` offline."
- "Run `review-sensei doctor` and show the effective backend, model, and Decision route."

Do not use this skill for:
- "Why is PR #42 still blocked by ReviewSensei on GitHub?" (hosted PR triage and recovery)
- "Install the ReviewSensei GitHub App and prepare a V6 workflow caller." (GitHub App onboarding)
- "Migrate all our org repositories from ReviewSensei v5 to v6." (multi-repository workflow migration)
- "Fix the bug in `calc.py` and push a commit." (implementation/repair task, not a review-only request)

## Before you start

Check the installed CLI and effective configuration offline before any review:

```bash
review-sensei --version
review-sensei config validate
review-sensei config show --explain
review-sensei doctor --json
```

- `review-sensei` 0.9.4 or later is required for `plan --diff ... --json --diff-inventory-only`.
- If `review-sensei` is missing, stop with zero unintended work and tell the
  user to install a pinned release in an isolated virtual environment (see
  [Install, update, remove](references/install.md)). Do not install packages,
  edit `.reviewsensei.yml`, or switch providers on your own.
- Inspect both the primary inference route and the optional Decision route from
  `config show --explain` and `doctor --json`. Explicit CLI flags, then
  `REVIEWSENSEI_PROVIDER` and `REVIEWSENSEI_MODEL`, override `.reviewsensei.yml`.
- `doctor --json` without `--network` makes no network calls. An
  `automation-admission` action for a missing session ledger does not block a
  one-shot local review. `doctor --network` is probe-only and requires explicit
  authorization; non-loopback probes also require `--allow-data-egress`.

## Effects and permissions

| Operation | Reads | Writes | Network / external effect | Explicit permission needed |
| --- | --- | --- | --- | --- |
| `--version`, `config validate`, `config show --explain` | `.reviewsensei.yml`, env | None | None | No |
| `doctor --json` (without `--network`) | `.reviewsensei.yml`, env, packaged assets | None | None | No |
| `doctor --network` (optional `--allow-data-egress`) | `.reviewsensei.yml`, env | None | Read-only endpoint probe | Yes |
| Local `git rev-parse` / `git diff` to temp file | Local Git refs, index, or worktree | Private temp patch file only | None (offline) | No (confirm scope first) |
| Guarded `prepare-diff` below | Local history and pinned commits | Private temp patch file | Local Git only | No. Unguarded calls may fetch and change Git refs. |
| `plan --diff ... --json` / `--diff-inventory-only` | Patch file, `.reviewsensei.yml` | None | None | No |
| `review-sensei --diff ... --format json --output ... --outcome ...` | Patch file, `.reviewsensei.yml`, optional trusted context | Private result and outcome files only | Provider inference (local loopback or configured remote) | Yes for live inference and data destination |
| Source edits, tests, commits | Repository files | Worktree / index | None (local) | Yes, separate repair request required |

## Workflow

1. **Resolve setup and routes.** Run the offline checks above. Confirm the
   effective backend, model, endpoint, and Decision route. Do not substitute
   another provider, enable a remote Decision route, or raise limits.
2. **Create a private temporary directory and capture the exact requested diff.**
   Always create `work` before choosing a scope and bind a single `patch`
   variable so steps 3 and 4 operate on the exact requested input:

   ```bash
   work=$(mktemp -d) || exit 2
   ```

   Choose **one** scope below:
   - **Committed endpoints** (`origin/main` to `HEAD`, excluding uncommitted
     changes). Pin both local commits before calling
     `prepare-diff`. Use Git 2.45 or later
     for the lazy-fetch guard. The guard disables Git transport. Configured
     diff and textconv helpers can still run, so use a supplied patch if you
     cannot trust the local Git configuration and helpers to stay offline.
     Run the whole block in a script. Stop on missing refs,
     shallow or partial history, or any failed Git command. Request a supplied
     patch or a complete local clone. Fetching needs separate permission.
  ```bash
  base_ref="origin/main"
  head_ref="HEAD"
  patch="$work/pr.patch"
  (
    export GIT_ALLOW_PROTOCOL='' GIT_NO_LAZY_FETCH=1 GIT_NO_REPLACE_OBJECTS=1 GIT_OPTIONAL_LOCKS=0
    if [ "$(git rev-parse --is-shallow-repository)" != false ]; then
      echo "Offline review requires a complete local history or a supplied patch" >&2
      exit 2
    fi
    if git config --name-only --get-regexp '^(extensions\.partialclone|remote\..*\.(promisor|partialclonefilter))$' >/dev/null; then
      echo "Use a complete local clone or supply the patch for this partial clone" >&2
      exit 2
    else
      [ "$?" -eq 1 ] || exit 2
    fi
    resolve_local() {
      git rev-parse --verify --quiet --end-of-options "$1^{commit}" ||
        { echo "Missing local commit for $1" >&2; return 2; }
    }
    base_oid=$(resolve_local "$base_ref") || exit 2
    head_oid=$(resolve_local "$head_ref") || exit 2
    review-sensei prepare-diff --repository . --base-ref "$base_oid" --head-ref "$head_oid" --output "$patch"
  ) || exit "$?"
  ```
   - **Staged changes only:**
  ```bash
  patch="$work/staged.patch"
  GIT_NO_LAZY_FETCH=1 GIT_ALLOW_PROTOCOL='' git diff --cached --no-color --no-ext-diff --no-textconv --src-prefix=a/ --dst-prefix=b/ > "$patch" || exit 2
  ```
   - **Unstaged tracked changes only:**
  ```bash
  patch="$work/unstaged.patch"
  GIT_NO_LAZY_FETCH=1 GIT_ALLOW_PROTOCOL='' git diff --no-color --no-ext-diff --no-textconv --src-prefix=a/ --dst-prefix=b/ > "$patch" || exit 2
  ```
     `git diff` omits untracked files. Check `git ls-files --others --exclude-standard`
     and report any untracked files separately as unreviewed unless the user
     explicitly includes them.
   - **Supplied patch or untrusted PR diff:**
  ```bash
  patch="$SUPPLIED_PATCH"
  ```
     Inspect the supplied patch as data from a trusted base; never check out or
     execute untrusted head code or load its `.reviewsensei.yml`, stages, or
     categories.

   Confirm the captured file is non-empty (`test -s "$patch"`) before continuing.
   Stop and report if a ref is missing locally or the requested scope is empty.
3. **Inspect offline before inference.** Run the exact text inventory and plan
   on `"$patch"`:
  ```bash
  review-sensei plan --diff "$patch" --json --diff-inventory-only
  review-sensei plan --diff "$patch" --json
  ```
   Check for secrets, unintended files, binary/rename/mode/symlink exclusions,
   and exact paths and hunks. An offline inventory or ready plan establishes no
   review verdict.
4. **Run authorized assessment.** Only when the user authorized assessment on
   that scope and destination:
  ```bash
  review-sensei --diff "$patch" --format json --output "$work/review.json" --outcome "$work/outcome.json"
  ```
5. **Report from both result and outcome, then stop.**
   - Read both `$work/review.json` and `$work/outcome.json` and preserve the
     exact exit code.
   - Report exact scope (refs, staged, unstaged, or supplied patch), any
     untracked files omitted from scope, requested vs covered paths and hunks,
     omitted/unsupported files, required fixes (`blocking: true`), optional
     findings, unresolved human decisions, and evidence.
   - **Stop here** unless the user explicitly requested repairs. Do not edit
     source files, stage changes, commit, or write to GitHub during a
     review-only request.
   - When repair is explicitly requested: keep repair separate from assessment,
     make focused edits, run focused tests, identify the new candidate diff or
     commit, and obtain a fresh authorized assessment into a new output path
     where required. Never present a self-edit as independent approval.

## Stop conditions

Stop and report without mutating repository files or retrying silently when:
- `review-sensei` or `git` is missing or the CLI version lacks required flags.
- A local commit is missing, the clone is shallow or partial, or the offline guard failed. Do not continue with a partial patch.
- The requested diff is empty, contains secrets, or fails validation.
- Untracked files exist in an unstaged review request (report them separately
  as excluded rather than staging or adding them silently).
- `plan --diff-inventory-only` rejects an unsupported diff (binary, rename,
  copy, mode change, symlink, duplicate record, or missing regular mode).
- Inference is not authorized for the configured destination or data.
- A review exits `2` (`partial`, `provider_failed`, `budget_exhausted`,
  `action_required`, or `invalid-input`).

## Failure handling and recovery

- **Exit codes (keep commands separate):**
  - Default one-shot review (`--exit-semantics review`):
    - `0`: complete review with no required fixes or required human decisions.
    - `1`: complete review with required fixes remaining.
    - `2`: incomplete review (`partial`, `provider_failed`, `budget_exhausted`),
      invalid input, or human decision required (`action_required`).
  - `doctor`: `0` (pass), `2` (action required / invalid), `3` (unknown).
  - `plan`: `0` (ready), `2` (invalid input), `3` (not ready).
  - `prepare-diff`: `0` (patch written), `1` (invalid ref, empty diff, or limit error).
- **Retain partial evidence:** when a diff includes an unsupported file (such as
  a binary), `review-sensei` exits `2` with `status: "partial"` and writes both
  the partial `review.json` (containing valid findings for reviewed text files)
  and `outcome.json`. Report the partial coverage and valid findings; never
  treat partial coverage as clean.
- **Held human decisions:** when `outcome.json` reports `action_required` or
  pending decisions (exit `2`), list each unresolved decision and stop; do not
  treat a held review as clean or invent a disposition.
- **Avoid stale outputs on restart:** if a rerun fails with `provider_failed`,
  `review-sensei` updates `--outcome` but does not overwrite an existing
  `--output` file. Use a fresh temporary directory or remove prior output files
  before an authorized rerun so stale results are never mistaken for new ones.
- **No silent retries:** record the first actionable diagnostic in
  `outcome.json` (`diagnostic`, `stage_summary`, `provider_calls`) and fix the
  underlying cause before any authorized rerun.

## Examples

Self-contained offline examples using `--provider fixture` and bundled synthetic
assets live in [Examples](references/examples.md), including:
- committed endpoints (`prepare-diff` with local ref guard), staged, unstaged,
  and supplied-patch scopes using a single `patch` variable;
- two-file, three-hunk diff inventory and coverage with distractor isolation;
- unsupported binary diff refusal and partial-result retention;
- empty-diff and untracked-file handling, held decisions, and review-only vs
  explicitly requested repair contrast with zero-mutation proof.

## Install, update, remove

See [Install, update, remove](references/install.md) for safe POSIX `/bin/sh`
installation, update, and removal of this single folder from an immutable
reviewed commit SHA without overwriting custom copies.

Optional upstream provenance (pinned reference only, not required offline):
[installation](https://github.com/malsabbagh/review-sensei/blob/fbfb7e628b76a972d50f289207fb1f43bdce1010/docs/installation.md),
[data handling](https://github.com/malsabbagh/review-sensei/blob/fbfb7e628b76a972d50f289207fb1f43bdce1010/docs/data-handling.md#data-sent-to-a-provider),
[diagnostics](https://github.com/malsabbagh/review-sensei/blob/fbfb7e628b76a972d50f289207fb1f43bdce1010/docs/diagnostics.md),
[review decisions](https://github.com/malsabbagh/review-sensei/blob/fbfb7e628b76a972d50f289207fb1f43bdce1010/docs/review-decisions.md).
