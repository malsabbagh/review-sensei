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

## 1. Exact inventory and coverage on a two-file, three-hunk staged diff

In a target repository with staged changes across `calc.py` (two hunks) and
`limits.py` (one hunk), capture the staged diff to a private temporary
directory, check its exact inventory, and run a review-only fixture assessment:

```bash
work=$(mktemp -d)
skill=".agents/skills/local-reviewsensei"
git diff --cached --no-color --no-ext-diff --no-textconv --src-prefix=a/ --dst-prefix=b/ > "$work/staged.patch"
review-sensei plan --diff "$work/staged.patch" --json --diff-inventory-only > "$work/inventory.json"
review-sensei --diff "$work/staged.patch" --config "$skill/assets/config.yml" --provider fixture --model fixture-v1 --fixture-response "$skill/assets/fixture-findings.json" --format json --output "$work/review.json" --outcome "$work/outcome.json" --no-learning-proposals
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
  and Git refs are unchanged.

## 2. Independent unstaged diff selection

To review only unstaged tracked edits without touching staged changes:

```bash
git diff --no-color --no-ext-diff --no-textconv --src-prefix=a/ --dst-prefix=b/ > "$work/unstaged.patch"
review-sensei plan --diff "$work/unstaged.patch" --json --diff-inventory-only > "$work/unstaged-inventory.json"
```

Expected results:
- Exits `0` when unstaged tracked text hunks exist and lists only the unstaged
  paths and hunks.
- Exits `2` if no unstaged tracked changes exist (`diff must be a non-empty string`).

## 3. Unsupported binary diff refusal and partial-result retention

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

## 4. Review-only vs explicitly requested repair

- **Review-only request:** stop after step 1. File contents, Git index, and
  Git refs match their pre-review snapshot; zero source edits and zero GitHub
  writes occur.
- **Explicitly requested repair:** apply the fix to the source file in a
  separate step, run focused tests, generate a fresh diff for the new
  candidate, and run a fresh authorized assessment into a new output path
  (for example using `fixture-clean.json` in this offline test, which exits `0`
  with `status: "reviewed"` and zero blocking findings).
