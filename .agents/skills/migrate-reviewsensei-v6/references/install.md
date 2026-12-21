# Install, update, and remove `migrate-reviewsensei-v6`

## Prerequisites

- Python 3.11–3.14 (stdlib only; no `review-sensei` package install required).
- `git` for cloning and pushing migration branches during `--apply`.
- `gh` CLI authenticated with read access for `--dry-run`, plus push and PR
  creation access for explicitly authorized `--apply`.

## Install this skill folder

Copy only `.agents/skills/migrate-reviewsensei-v6/` (including `scripts/`,
`resources/`, and `references/`) from a reviewed ReviewSensei commit SHA into
the target repository's `.agents/skills/` directory. Do not install globally or
modify settings.

```bash
rev=$(git -C /path/to/review-sensei rev-parse HEAD)
echo "Reviewing skill at $rev"

dest="/path/to/target-repo/.agents/skills/migrate-reviewsensei-v6"
if [ -e "$dest" ]; then
  diff -ru "$dest" "/path/to/review-sensei/.agents/skills/migrate-reviewsensei-v6"
  echo "Destination exists; compare and preserve any custom edits before replacing."
else
  mkdir -p "$(dirname "$dest")"
  cp -R "/path/to/review-sensei/.agents/skills/migrate-reviewsensei-v6" "$dest"
fi
```

## Update

Compare against the new reviewed commit before replacing:

```bash
diff -ru "$dest" "/path/to/review-sensei/.agents/skills/migrate-reviewsensei-v6"
```

Merge local customizations manually rather than overwriting.

## Remove

Check for custom edits, then remove only this folder:

```bash
rm -rf "/path/to/target-repo/.agents/skills/migrate-reviewsensei-v6"
```
