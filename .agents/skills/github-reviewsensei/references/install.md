# Install, update, and remove `github-reviewsensei`

## Prerequisites

- **Offline triage from supplied evidence:** Python 3.11–3.14 only (no
  `review-sensei-github` or `gh` required).
- **Live read-only GitHub inspection:** `gh` CLI with read access to the
  target repository.
- **Local caller checks (`review-sensei-github setup --check` / `--diff`):**
  install matching pinned `review-sensei` and `review-sensei-github` releases
  in an isolated Python virtual environment:
  ```sh
  python3 -m venv /path/to/reviewsensei-venv
  /path/to/reviewsensei-venv/bin/python -m pip install "review-sensei==0.9.6" "review-sensei-github==0.3.41"
  ```

## Install this skill folder (plain `/bin/sh`)

Extract only `.agents/skills/github-reviewsensei/` (including `references/` and
`assets/`) from an immutable reviewed ReviewSensei commit SHA into a temporary
archive, stage and verify it, compare against any existing installation, and
never overwrite custom edits.

```sh
#!/bin/sh
set -eu

repo="${1:?usage: repo rev dest}"
ref="${2:?usage: repo rev dest}"
dest="${3:?usage: repo rev dest}"
skill_rel=".agents/skills/github-reviewsensei"

rev=$(git -C "$repo" rev-parse --verify "${ref}^{commit}")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

git -C "$repo" archive --format=tar --output="$tmp/skill.tar" "$rev" "$skill_rel"
mkdir -p "$tmp/stage"
tar -xf "$tmp/skill.tar" -C "$tmp/stage"
staged="$tmp/stage/$skill_rel"
test -f "$staged/SKILL.md"

if [ -e "$dest" ]; then
  if ! diff -ru "$dest" "$staged" >/dev/null; then
    diff -ru "$dest" "$staged" || true
    echo "Destination exists with differences; preserving custom edits." >&2
    exit 2
  fi
  echo "Already installed identically at $rev."
  exit 0
fi

parent=$(dirname "$dest")
mkdir -p "$parent"
cp -R "$staged" "$tmp/copy"
mv "$tmp/copy" "$dest"
diff -ru "$staged" "$dest" >/dev/null
echo "Installed $skill_rel from $rev to $dest"
```

Record `$rev` in your commit message or notes so future updates can verify
whether local customizations were made.

## Update (plain `/bin/sh`, refuses to overwrite custom edits)

Compare the installed folder against the previously recorded `$baseline_rev`
before replacing with `$new_rev`. Keep a backup outside `.agents/skills/` and
verify readback:

```sh
#!/bin/sh
set -eu

repo="${1:?usage: repo baseline_rev new_rev dest backup_dir}"
baseline_ref="${2:?usage: repo baseline_rev new_rev dest backup_dir}"
new_ref="${3:?usage: repo baseline_rev new_rev dest backup_dir}"
dest="${4:?usage: repo baseline_rev new_rev dest backup_dir}"
backup_dir="${5:?usage: repo baseline_rev new_rev dest backup_dir}"
skill_rel=".agents/skills/github-reviewsensei"

baseline_rev=$(git -C "$repo" rev-parse --verify "${baseline_ref}^{commit}")
new_rev=$(git -C "$repo" rev-parse --verify "${new_ref}^{commit}")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

git -C "$repo" archive --format=tar --output="$tmp/base.tar" "$baseline_rev" "$skill_rel"
git -C "$repo" archive --format=tar --output="$tmp/new.tar" "$new_rev" "$skill_rel"
mkdir -p "$tmp/base" "$tmp/new"
tar -xf "$tmp/base.tar" -C "$tmp/base"
tar -xf "$tmp/new.tar" -C "$tmp/new"
test -f "$tmp/base/$skill_rel/SKILL.md"
test -f "$tmp/new/$skill_rel/SKILL.md"

if ! diff -ru "$tmp/base/$skill_rel" "$dest" >/dev/null; then
  diff -ru "$tmp/base/$skill_rel" "$dest" || true
  echo "Custom edits detected against $baseline_rev; merge manually instead of overwriting." >&2
  exit 2
fi

dest="${dest%/}"
backup_dir="${backup_dir%/}"
case "$dest" in
  */skills/github-reviewsensei) ;;
  *) echo "Refusing unexpected destination: $dest" >&2; exit 2 ;;
esac
case "$dest" in
  */../*|*/..) echo "Refusing unsafe destination: $dest" >&2; exit 2 ;;
esac
case "$backup_dir" in
  ""|/|*/../*|*/..) echo "Refusing unsafe backup directory: $backup_dir" >&2; exit 2 ;;
esac
test -n "$baseline_rev"
mkdir -p "$backup_dir"
backup="$backup_dir/github-reviewsensei.$baseline_rev"
case "$backup" in
  "$backup_dir"/*) ;;
  *) echo "Refusing unexpected backup path: $backup" >&2; exit 2 ;;
esac
case "$backup" in
  "$dest"|"$dest"/*) echo "Refusing backup path inside destination: $backup" >&2; exit 2 ;;
esac
rm -rf "$backup"
mv "$dest" "$backup"
cp -R "$tmp/new/$skill_rel" "$dest"
diff -ru "$tmp/new/$skill_rel" "$dest" >/dev/null
echo "Updated $dest from $baseline_rev to $new_rev (backup at $backup)"
```

## Remove (plain `/bin/sh`)

Verify no custom edits remain against `$baseline_rev`, then remove only this
folder:

```sh
#!/bin/sh
set -eu

repo="${1:?usage: repo baseline_rev dest}"
baseline_ref="${2:?usage: repo baseline_rev dest}"
dest="${3:?usage: repo baseline_rev dest}"
skill_rel=".agents/skills/github-reviewsensei"

baseline_rev=$(git -C "$repo" rev-parse --verify "${baseline_ref}^{commit}")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

git -C "$repo" archive --format=tar --output="$tmp/base.tar" "$baseline_rev" "$skill_rel"
mkdir -p "$tmp/base"
tar -xf "$tmp/base.tar" -C "$tmp/base"
test -f "$tmp/base/$skill_rel/SKILL.md"

if ! diff -ru "$tmp/base/$skill_rel" "$dest" >/dev/null; then
  diff -ru "$tmp/base/$skill_rel" "$dest" || true
  echo "Custom edits detected; refusing to remove $dest automatically." >&2
  exit 2
fi

dest="${dest%/}"
case "$dest" in
  */skills/github-reviewsensei) ;;
  *) echo "Refusing to remove unexpected destination: $dest" >&2; exit 2 ;;
esac
case "$dest" in
  */../*|*/..) echo "Refusing to remove unsafe destination: $dest" >&2; exit 2 ;;
esac
rm -rf "$dest"
test ! -e "$dest"
echo "Removed $dest"
```
