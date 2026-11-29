#!/usr/bin/env bash
# The caller has fetched protected main with actions/checkout and removed its credentials.
# Select commits locally so a gate output cannot supply a remote checkout ref.
set -euo pipefail
export GIT_NO_REPLACE_OBJECTS=1

if [[ $# != 1 && $# != 2 ]]; then
  echo "Usage: major_tag_checkout.sh COMMIT [NEW_WORKTREE]" >&2
  exit 2
fi

commit=$1
if [[ ! "$commit" =~ ^[0-9a-f]{40}$ ]] ||
   [[ "$(git rev-parse --verify "$commit^{commit}")" != "$commit" ]] ||
   ! git merge-base --is-ancestor "$commit" refs/remotes/origin/main; then
  echo "Expected an exact commit in protected main history" >&2
  exit 1
fi

if [[ $# == 2 ]]; then
  exec git worktree add --quiet --detach "$2" "$commit"
fi
exec git checkout --quiet --detach "$commit"
