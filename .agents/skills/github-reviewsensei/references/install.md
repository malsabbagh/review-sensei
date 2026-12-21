# Install, update, and remove `github-reviewsensei`

## Prerequisites

- **Offline triage from supplied evidence:** Python 3.11–3.14 only (no
  `review-sensei-github` or `gh` required).
- **Live read-only GitHub inspection:** `gh` CLI with read access to the
  target repository.
- **Local caller checks (`review-sensei-github setup --check` / `--diff`):**
  install matching pinned `review-sensei` and `review-sensei-github` releases
  in an isolated Python virtual environment:
  ```bash
  python3 -m venv /path/to/reviewsensei-venv
  /path/to/reviewsensei-venv/bin/python -m pip install "review-sensei==0.9.6" "review-sensei-github==0.3.41"
  ```

## Install this skill folder

Copy only `.agents/skills/github-reviewsensei/` (including `references/` and
`assets/`) from a reviewed ReviewSensei commit SHA into the target repository's
`.agents/skills/` directory. Do not install globally or modify settings.

```bash
rev=$(git -C /path/to/review-sensei rev-parse HEAD)
echo "Reviewing skill at $rev"

dest="/path/to/target-repo/.agents/skills/github-reviewsensei"
if [ -e "$dest" ]; then
  diff -ru "$dest" "/path/to/review-sensei/.agents/skills/github-reviewsensei"
  echo "Destination exists; compare and preserve any custom edits before replacing."
else
  mkdir -p "$(dirname "$dest")"
  cp -R "/path/to/review-sensei/.agents/skills/github-reviewsensei" "$dest"
fi
```

## Update

Compare against the new reviewed commit before replacing:

```bash
diff -ru "$dest" "/path/to/review-sensei/.agents/skills/github-reviewsensei"
```

Merge local customizations manually rather than overwriting.

## Remove

Check for custom edits, then remove only this folder:

```bash
rm -rf "/path/to/target-repo/.agents/skills/github-reviewsensei"
```
