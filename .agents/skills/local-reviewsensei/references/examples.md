# Local ReviewSensei examples

These examples run offline with Git, the installed `review-sensei` CLI, and the
bundled synthetic assets in `../assets/`. They require no provider credentials,
no network access, and no GitHub adapter.

## Bundled assets

- `../assets/config.yml`: minimal `schema: 1` configuration.
- `../assets/fixture-findings.json`: synthetic response with one required fix
  (`calc.py` line 2, `blocking: true`) and one optional note (`limits.py` line
  1, `blocking: false`).
- `../assets/fixture-clean.json`: synthetic clean response with zero comments.

## 1. Committed endpoints (offline-guarded `prepare-diff`)

Use a complete checkout with Git 2.45 or later
and run the whole block in one script. The guard pins both commits, disables
Git transport and prevents lazy fetching. Use a supplied patch if local Git
configuration or diff and textconv helpers cannot be trusted to stay offline.

```bash
work=$(mktemp -d "${TMPDIR:-/tmp}/review-sensei.XXXXXXXX") || exit 2
base_ref="main"
head_ref="feature"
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
review-sensei plan --diff "$patch" --json --diff-inventory-only > "$work/pr-inventory.json"
```

Expected results:
- Missing refs and shallow or partial history stop the block before
  `prepare-diff`, including in a shell without `set -e`. Use a complete
  clone or a supplied patch. Fetching is a separate, authorized operation.
- `prepare-diff` exits `0` and writes only committed differences (uncommitted
  worktree and index edits are excluded).
- `plan --diff-inventory-only` exits `0` with the exact committed paths and hunks.

## 2. Exact inventory and coverage on a two-file, three-hunk staged diff

In a target repository with staged changes across `calc.py` (two hunks) and
`limits.py` (one hunk), capture the staged diff into `$work/staged.patch`,
check its exact inventory, and run a review-only fixture assessment:

```bash
work=$(mktemp -d) || exit 2
skill=".agents/skills/local-reviewsensei"
patch="$work/staged.patch"
GIT_NO_LAZY_FETCH=1 GIT_ALLOW_PROTOCOL='' git diff --cached --no-color --no-ext-diff --no-textconv --src-prefix=a/ --dst-prefix=b/ > "$patch" || exit 2
review-sensei plan --diff "$patch" --json --diff-inventory-only > "$work/inventory.json"
review-sensei --diff "$patch" --config "$skill/assets/config.yml" --provider fixture --model fixture-v1 --fixture-response "$skill/assets/fixture-findings.json" --format json --output "$work/review.json" --outcome "$work/outcome.json" --no-learning-proposals
```

Expected results:
- `plan --diff-inventory-only` exits `0` and writes `paths: ["calc.py", "limits.py"]`
  with 3 hunks (indices 1, 2 on `calc.py`; index 3 on `limits.py`).
- `review-sensei` exits `1` (`required-fixes-remain: reviewed`).
- `$work/review.json` reports `review_status: "complete"`, `coverage.fully_reviewed: true`,
  1 blocking finding and 1 non-blocking finding, and matches the inventory paths
  and hunk indices.
- `$work/outcome.json` reports `status: "reviewed"`, `provider_calls: 1`.
- Observable writes: only files inside `$work`. Repository files, Git index,
  Git refs, and any untracked files are unchanged.

## 3. Independent unstaged diff selection and untracked files

To review only unstaged tracked edits without touching staged changes:

```bash
work=$(mktemp -d) || exit 2
patch="$work/unstaged.patch"
GIT_NO_LAZY_FETCH=1 GIT_ALLOW_PROTOCOL='' git diff --no-color --no-ext-diff --no-textconv --src-prefix=a/ --dst-prefix=b/ > "$patch" || exit 2
git ls-files --others --exclude-standard > "$work/untracked.txt"
review-sensei plan --diff "$patch" --json --diff-inventory-only > "$work/unstaged-inventory.json"
```

Expected results:
- Exits `0` when unstaged tracked text hunks exist and lists only the unstaged
  paths and hunks (distinct from any staged hunks).
- Lists any untracked files in `$work/untracked.txt` so they are reported
  separately as excluded from the diff.
- Exits `2` if no unstaged tracked changes exist (`diff must be a non-empty string`).

## 4. Supplied patch inspected as data

For a patch file supplied outside the current checkout (for example from an
untrusted proposal):

```bash
work=$(mktemp -d) || exit 2
patch="$SUPPLIED_PATCH"
review-sensei plan --diff "$patch" --json --diff-inventory-only > "$work/supplied-inventory.json"
```

Expected results:
- Reads only `"$patch"` as data; does not inspect or execute untrusted head
  code, does not load its config, and leaves the checkout, index, and refs intact.
- Matches the exact paths and hunks present in `"$SUPPLIED_PATCH"`.

## 5. Unsupported binary diff refusal and partial-result retention

When a patch adds a binary file alongside text hunks:

```bash
review-sensei plan --diff "$work/with-binary.patch" --json --diff-inventory-only
review-sensei --diff "$work/with-binary.patch" --config "$skill/assets/config.yml" --provider fixture --model fixture-v1 --fixture-response "$skill/assets/fixture-findings.json" --format json --output "$work/partial-review.json" --outcome "$work/partial-outcome.json" --no-learning-proposals
```

Expected results:
- `plan --diff-inventory-only` exits `2` and prints
  `review-sensei: diff inventory does not support binary changes` on stderr
  with zero stdout.
- `review-sensei` exits `2` (`partial_coverage: partial`), retains the partial
  `$work/partial-review.json` (`review_status: "partial"`, `fully_reviewed: false`,
  binary file marked `outcome: "unsupported", reason: "binary"`, text findings
  preserved) and writes `$work/partial-outcome.json` (`status: "partial"`,
  `diagnostic: "partial_coverage"`).

## 6. Held decision, review-only vs explicitly requested repair

- **Held decision (`action_required`, exit `2`):** report unresolved human
  decisions and stop without treating the run as clean or inventing approval.
- **Review-only request:** stop after step 2. File contents, Git index, Git
  refs, and untracked files match their pre-review snapshot; zero source edits
  and zero GitHub writes occur.
- **Explicitly requested repair:** apply the fix to the source file in a
  separate step, run focused tests, generate a fresh diff for the new
  candidate, and run a fresh authorized assessment into a new output path
  (for example using `fixture-clean.json` in this offline test, which exits `0`
  with `status: "reviewed"` and zero blocking findings).
