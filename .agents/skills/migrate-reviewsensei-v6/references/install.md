# Install, update, and remove `migrate-reviewsensei-v6`

## Prerequisites

- Python 3.11–3.14 (stdlib only; no `review-sensei` package install required).
- `git` for archiving an immutable reviewed revision and cloning/pushing
  migration branches during `--apply --from-preview`.
- `gh` CLI authenticated with read access for `--dry-run`, plus push and PR
  creation access for explicitly authorized `--apply --from-preview`.
- POSIX `/bin/sh` and `tar` for the install/update snippets below.

## Install this skill folder

Extract only `.agents/skills/migrate-reviewsensei-v6/` (including `scripts/`,
`resources/`, and `references/`) from an immutable reviewed ReviewSensei commit
SHA into a temporary staging directory, verify the extracted files, check any
existing destination, swap into place with a backup when replacing, and read
back the installed tree. Do not install globally or modify settings.

These snippets run safely verbatim under plain `/bin/sh` (no `set -eu` required):

```sh
src_repo="/path/to/review-sensei"
target_repo="/path/to/target-repo"
rev="REPLACE_WITH_REVIEWED_COMMIT_SHA"
skill_rel=".agents/skills/migrate-reviewsensei-v6"
dest="$target_repo/$skill_rel"

resolved_rev=$(git -C "$src_repo" rev-parse --verify "${rev}^{commit}") || {
  echo "ERROR: could not resolve immutable commit SHA: $rev" >&2
  exit 1
}
echo "Installing $skill_rel from $resolved_rev"

tmpdir=$(mktemp -d) || {
  echo "ERROR: failed to create temporary staging directory" >&2
  exit 1
}
trap 'rm -rf "$tmpdir"' EXIT INT TERM

tarball="$tmpdir/skill.tar"
stage_root="$tmpdir/stage"
stage="$stage_root/$skill_rel"
mkdir -p "$stage_root" || exit 1

git -C "$src_repo" archive --format=tar --output="$tarball" "$resolved_rev" -- "$skill_rel" || {
  echo "ERROR: git archive failed for $resolved_rev" >&2
  exit 1
}
tar -xf "$tarball" -C "$stage_root" || {
  echo "ERROR: tar extraction failed" >&2
  exit 1
}

for req in \
  "SKILL.md" \
  "scripts/migrate_repo_to_v6.py" \
  "resources/review-sensei-review-v6.yml" \
  "resources/v6-setup-contract.json" \
  "references/examples.md" \
  "references/install.md"
do
  if [ ! -f "$stage/$req" ]; then
    echo "ERROR: staged skill is missing required file: $req" >&2
    exit 1
  fi
done

if [ -e "$dest" ]; then
  diff -ru "$dest" "$stage"
  diff_rc=$?
  if [ "$diff_rc" -eq 0 ]; then
    echo "Destination already matches $resolved_rev; no changes made."
    exit 0
  fi
  echo "Destination exists and differs from $resolved_rev." >&2
  echo "Review the diff above and preserve any custom edits before updating." >&2
  exit 1
fi

parent=$(dirname "$dest")
mkdir -p "$parent" || exit 1
mv "$stage" "$dest" || {
  echo "ERROR: failed to move staged skill into $dest" >&2
  exit 1
}

# Readback check against the archived tarball
verify_root="$tmpdir/verify"
mkdir -p "$verify_root" || exit 1
tar -xf "$tarball" -C "$verify_root" || exit 1
diff -ru "$verify_root/$skill_rel" "$dest" || {
  echo "ERROR: readback verification failed for $dest" >&2
  exit 1
}
echo "Installed and verified $dest from $resolved_rev"
```

## Update

After reviewing the diff against the previous baseline commit (`old_rev`) and
confirming there are no unmerged local customizations, stage the new immutable
revision (`new_rev`), swap with a backup, and verify by readback:

```sh
src_repo="/path/to/review-sensei"
target_repo="/path/to/target-repo"
old_rev="REPLACE_WITH_PREVIOUS_COMMIT_SHA"
new_rev="REPLACE_WITH_NEW_COMMIT_SHA"
skill_rel=".agents/skills/migrate-reviewsensei-v6"
dest="$target_repo/$skill_rel"

resolved_old=$(git -C "$src_repo" rev-parse --verify "${old_rev}^{commit}") || exit 1
resolved_new=$(git -C "$src_repo" rev-parse --verify "${new_rev}^{commit}") || exit 1

if [ ! -d "$dest" ]; then
  echo "ERROR: destination does not exist: $dest" >&2
  exit 1
fi

tmpdir=$(mktemp -d) || exit 1
trap 'rm -rf "$tmpdir"' EXIT INT TERM

mkdir -p "$tmpdir/old" "$tmpdir/new" || exit 1
git -C "$src_repo" archive --format=tar --output="$tmpdir/old.tar" "$resolved_old" -- "$skill_rel" || exit 1
git -C "$src_repo" archive --format=tar --output="$tmpdir/new.tar" "$resolved_new" -- "$skill_rel" || exit 1
tar -xf "$tmpdir/old.tar" -C "$tmpdir/old" || exit 1
tar -xf "$tmpdir/new.tar" -C "$tmpdir/new" || exit 1

# Refuse to overwrite if local edits diverge from baseline old_rev
diff -ru "$tmpdir/old/$skill_rel" "$dest" || {
  echo "ERROR: local edits detected relative to $resolved_old; merge manually." >&2
  exit 1
}

stage="$tmpdir/new/$skill_rel"
for req in \
  "SKILL.md" \
  "scripts/migrate_repo_to_v6.py" \
  "resources/review-sensei-review-v6.yml" \
  "resources/v6-setup-contract.json" \
  "references/examples.md" \
  "references/install.md"
do
  if [ ! -f "$stage/$req" ]; then
    echo "ERROR: staged skill is missing required file: $req" >&2
    exit 1
  fi
done

backup="$dest.bak.$$"
mv "$dest" "$backup" || {
  echo "ERROR: failed to move existing skill to backup $backup" >&2
  exit 1
}
if ! mv "$stage" "$dest"; then
  mv "$backup" "$dest"
  echo "ERROR: swap failed; restored $dest from $backup" >&2
  exit 1
fi

mkdir -p "$tmpdir/verify" || exit 1
tar -xf "$tmpdir/new.tar" -C "$tmpdir/verify" || exit 1
if ! diff -ru "$tmpdir/verify/$skill_rel" "$dest"; then
  rm -rf "$dest"
  mv "$backup" "$dest"
  echo "ERROR: readback verification failed; restored $dest from $backup" >&2
  exit 1
fi

echo "Updated and verified $dest to $resolved_new (backup retained at $backup)"
```

## Remove

Check for local edits against the reviewed baseline before removing only this
single folder:

```sh
src_repo="/path/to/review-sensei"
target_repo="/path/to/target-repo"
baseline_rev="REPLACE_WITH_INSTALLED_COMMIT_SHA"
skill_rel=".agents/skills/migrate-reviewsensei-v6"
dest="$target_repo/$skill_rel"

if [ ! -d "$dest" ]; then
  echo "Nothing to remove: $dest does not exist."
  exit 0
fi

resolved_base=$(git -C "$src_repo" rev-parse --verify "${baseline_rev}^{commit}") || exit 1
tmpdir=$(mktemp -d) || exit 1
trap 'rm -rf "$tmpdir"' EXIT INT TERM

mkdir -p "$tmpdir/base" || exit 1
git -C "$src_repo" archive --format=tar --output="$tmpdir/base.tar" "$resolved_base" -- "$skill_rel" || exit 1
tar -xf "$tmpdir/base.tar" -C "$tmpdir/base" || exit 1

diff -ru "$tmpdir/base/$skill_rel" "$dest" || {
  echo "ERROR: local edits detected relative to $resolved_base; review before deleting." >&2
  exit 1
}

rm -rf "$dest" || {
  echo "ERROR: failed to remove $dest" >&2
  exit 1
}
echo "Removed $dest"
```
