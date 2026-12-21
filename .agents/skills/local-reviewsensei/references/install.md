# Install, update, and remove `local-reviewsensei`

## CLI prerequisites

Install a pinned `review-sensei` release in an isolated Python virtual
environment (Python 3.11–3.14):

```bash
python3 -m venv /path/to/reviewsensei-venv
/path/to/reviewsensei-venv/bin/python -m pip install "review-sensei==0.9.6"
/path/to/reviewsensei-venv/bin/review-sensei --version
```

`git` is required for `prepare-diff` and local diff capture. The
`review-sensei-github` package is not required.

## Install this skill folder

Copy only `.agents/skills/local-reviewsensei/` from a reviewed ReviewSensei
commit SHA into the target repository's `.agents/skills/` directory. Do not
install globally or modify editor/agent settings.

```bash
# 1. Record the reviewed ReviewSensei commit SHA from your trusted clone:
rev=$(git -C /path/to/review-sensei rev-parse HEAD)
echo "Reviewing skill at $rev"

# 2. Check whether a copy already exists before copying:
dest="/path/to/target-repo/.agents/skills/local-reviewsensei"
if [ -e "$dest" ]; then
  diff -ru "$dest" "/path/to/review-sensei/.agents/skills/local-reviewsensei"
  echo "Destination exists; compare and preserve any custom edits before replacing."
else
  mkdir -p "$(dirname "$dest")"
  cp -R "/path/to/review-sensei/.agents/skills/local-reviewsensei" "$dest"
fi
```

Record `$rev` in your commit message or notes so future updates can detect
local customizations.

## Update

Compare your installed folder against the new reviewed commit before replacing:

```bash
diff -ru "$dest" "/path/to/review-sensei/.agents/skills/local-reviewsensei"
```

If you have local customizations, merge them manually rather than overwriting.

## Remove

Check for custom edits, then remove only this folder:

```bash
rm -rf "/path/to/target-repo/.agents/skills/local-reviewsensei"
```
