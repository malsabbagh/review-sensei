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

Verify both refs exist locally before calling `prepare-diff` so an offline run
never fetches from `origin`:

```bash
work=$(mktemp -d)
base_ref="main"
head_ref="feature"
git rev-parse --verify --quiet "${base_ref}^{commit}" >/dev/null
git rev-parse --verify --quiet "${head_ref}^{commit}" >/dev/null
patch="$work/pr.patch"
review-sensei prepare-diff --repository . --base-ref "$base_ref" --head-ref "$head_ref" --output "$patch"
review-sensei plan --diff "$patch" --json --diff-inventory-only > "$work/pr-inventory.json"
```

Expected results:
- If either ref is missing locally, `git rev-parse` exits non-zero before
  `prepare-diff` runs and before any network call can happen.
- `prepare-diff` exits `0` and writes only committed differences (uncommitted
  worktree and index edits are excluded).
- `plan --diff-inventory-only` exits `0` with the exact committed paths and hunks.

## 2. Exact inventory and coverage on a two-file, three-hunk staged diff

In a target repository with staged changes across `calc.py` (two hunks) and
`limits.py` (one hunk), capture the staged diff into `$work/staged.patch`,
check its exact inventory, and run a review-only fixture assessment:

```bash
work=$(mktemp -d)
skill=".agents/skills/local-reviewsensei"
patch="$work/staged.patch"
git diff --cached --no-color --no-ext-diff --no-textconv --src-prefix=a/ --dst-prefix=b/ > "$patch"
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
work=$(mktemp -d)
patch="$work/unstaged.patch"
git diff --no-color --no-ext-diff --no-textconv --src-prefix=a/ --dst-prefix=b/ > "$patch"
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
work=$(mktemp -d)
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
