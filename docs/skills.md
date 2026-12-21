# ReviewSensei agent skills

ReviewSensei ships three standalone agent skill folders under `.agents/skills/`.
Each folder is self-contained: copy only the folder for the job you need into
your target repository's `.agents/skills/` directory. No ReviewSensei source
checkout, companion skill, peer Sensei product, or global installation is
required.

## Supported jobs

| Skill folder | Job | Default write posture | Core prerequisites |
| --- | --- | --- | --- |
| `.agents/skills/local-reviewsensei/` | Local diff inventory, setup diagnosis, and one-shot local CLI reviews (committed, staged, unstaged, or supplied patch). | Read-only (no source edits, no GitHub writes). | `review-sensei` (>= 0.9.4 for `--diff-inventory-only`), `git`. |
| `.agents/skills/github-reviewsensei/` | Hosted V6 GitHub App onboarding, read-only PR triage, and explicitly authorized V6 recovery on the exact head SHA. | Read-only for triage; explicit permission required for any PR comment, rerun, or repair. | Python 3.11+ for offline supplied records; `gh` for live reads; matching `review-sensei` + `review-sensei-github` for local `setup --check`/`--diff`. |
| `.agents/skills/migrate-reviewsensei-v6/` | Paginated audit and preview-bound migration of repositories from legacy v5/v4 callers to `review-sensei-v6.yml@v6-stable`. | Dry-run by default; `--apply` requires an explicitly authorized preview. | Python 3.11+, `git`, `gh` (or a recording fake `gh` for offline testing). |

## Example prompts

- **`local-reviewsensei`**
  - "Review my staged changes before I commit."
  - "Inspect the exact file and hunk inventory of `candidate.patch` offline."
  - "Run `review-sensei doctor` and show the effective backend, model, and Decision route."
- **`github-reviewsensei`**
  - "Why is PR #42 still blocked by ReviewSensei?"
  - "Inspect the ReviewSensei check, native review, and Actions run for PR #42 and tell me the safe next step."
  - "Prepare a read-only V6 caller setup check for this repository."
- **`migrate-reviewsensei-v6`**
  - "Audit all repositories under `acme` to see which ones still run ReviewSensei v5."
  - "Preview migrating `acme/widgets` to `v6-stable` without opening any PRs."

## Install from a reviewed revision

Pick a reviewed ReviewSensei commit SHA, record it, and copy only the folder
you need into `<target-repo>/.agents/skills/<skill-name>/`. Do not install
globally or alter editor/agent settings.

```bash
# Record the reviewed commit SHA from your trusted ReviewSensei clone:
rev=$(git -C /path/to/review-sensei rev-parse HEAD)
echo "Installing from $rev"

skill="local-reviewsensei"  # or github-reviewsensei, or migrate-reviewsensei-v6
dest="/path/to/target-repo/.agents/skills/$skill"

if [ -e "$dest" ]; then
  diff -ru "$dest" "/path/to/review-sensei/.agents/skills/$skill"
  echo "Destination exists; compare and preserve custom copies before replacing."
else
  mkdir -p "$(dirname "$dest")"
  cp -R "/path/to/review-sensei/.agents/skills/$skill" "$dest"
fi
```

## Detect custom copies, update, and remove

- **Detect custom copies:** compare your installed folder against the recorded
  upstream commit SHA (`diff -ru "$dest" "/path/to/review-sensei/.agents/skills/$skill"`).
  Any difference indicates a local customization that must be preserved.
- **Update:** check out the new reviewed commit SHA, run `diff -ru` against
  your installed folder, and merge custom edits manually instead of overwriting.
- **Remove:** check for custom edits you want to keep, then remove only that
  folder (`rm -rf "$dest"`).

## Boundaries

A skill supplies guidance within existing policy. It never selects a new
account, provider, model, or budget; never grants permissions, waives required
checks, approves a PR, merges, publishes, or deploys.
