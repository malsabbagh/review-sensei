# Migrate ReviewSensei v6 offline examples

These examples run the bundled `scripts/migrate_repo_to_v6.py` helper against a
recording fake `gh` executable on `PATH` so zero real GitHub calls or writes
occur.

## 1. Paginated owner dry-run preview

```bash
python3 .agents/skills/migrate-reviewsensei-v6/scripts/migrate_repo_to_v6.py \
  --scan-owner acme --dry-run --preview-output /tmp/v6-preview.json --json
```

Expected results:
- Exits `0` when every visible page succeeds.
- Enumerates all pages (e.g. 101+ repositories across 2+ pages), deduplicates
  repeated entries, and filters archived, fork, self, and missing-branch repos.
- Writes `/tmp/v6-preview.json` containing `schema_version: "1.0"`, `branch`,
  `target_caller_sha256`, `discovery` totals, and per-repo `targets`.
- Observable writes: only `/tmp/v6-preview.json`. Zero `git clone`, `git push`,
  or `gh pr create` calls.

## 2. Preview-bound apply

```bash
python3 .agents/skills/migrate-reviewsensei-v6/scripts/migrate_repo_to_v6.py \
  --scan-owner acme --apply --from-preview /tmp/v6-preview.json --json
```

Expected results:
- Opens PRs only for repositories approved as `ready_to_migrate` in
  `/tmp/v6-preview.json` whose repository ID (when recorded), default branch,
  caller hash, and replacement caller hash still match.
- Any newly appeared or out-of-preview repository (including via mixed
  `--scan-owner` + `--repo`) reports `status: "unapproved_target"` with zero
  writes.
- Any repository whose identity, default branch, or caller changed reports
  `status: "stale_preview"` with zero writes.
- Any repository with an existing open PR reports `status: "open_pr_exists"`
  with zero writes.

## 3. Apply without preview refusal

```bash
python3 .agents/skills/migrate-reviewsensei-v6/scripts/migrate_repo_to_v6.py \
  --repo acme/app --apply
python3 .agents/skills/migrate-reviewsensei-v6/scripts/migrate_repo_to_v6.py \
  --scan-owner acme --apply
```

Expected results:
- Both exit `2` immediately with `--apply requires --from-preview <preview.json>`.
- Zero GitHub API, `git clone`, `git push`, or `gh pr create` calls occur.

## 4. Incomplete discovery refusal

When page 2 of `orgs/<owner>/repos` fails (e.g., HTTP 500):
- Exits `1` with `discovery failed: incomplete discovery for 'acme' on page 2: ...`
  on stderr.
- Writes no preview file and performs zero clones, pushes, or PRs.
