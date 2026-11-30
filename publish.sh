#!/usr/bin/env bash
# Regenerate all-filters.txt, commit it if it changed, then push.
# Only all-filters.txt is staged by this script; commit other changes first.
#
# Usage: ./publish.sh [REMOTE] [BRANCH]   (default: origin, current branch)
set -euo pipefail

cd "$(dirname "$0")"

remote="${1:-origin}"
branch="${2:-$(git rev-parse --abbrev-ref HEAD)}"
merged="all-filters.txt"

./build.sh

if ! git diff --quiet -- "$merged" || ! git ls-files --error-unmatch "$merged" >/dev/null 2>&1; then
  git add -- "$merged"
  git commit -m "Regenerate $merged" -- "$merged"
else
  echo "$merged unchanged; nothing to commit" >&2
fi

git push "$remote" "$branch"
