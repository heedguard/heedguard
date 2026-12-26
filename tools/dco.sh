#!/usr/bin/env bash
# Checks that every commit of a range carries its author's Signed-off-by.
# Usage: tools/dco.sh origin/main..HEAD
# Merge commits are skipped. It needs the whole range: a shallow clone fails.
set -euo pipefail

[[ $# -eq 1 && -n "$1" && "$1" != -* ]] || { echo "usage: tools/dco.sh RANGE" >&2; exit 2; }

commits="$(git rev-list --no-merges "$1" --)"
lower() { tr '[:upper:]' '[:lower:]'; }

bad=0 n=0
for c in $commits; do
  n=$((n + 1))
  email="$(git show -s --format=%ae "$c" | lower)"
  # Dependabot signs off with another address than the one it commits with.
  [[ "$email" == "49699333+dependabot[bot]@users.noreply.github.com" ]] && email="support@github.com"
  signed="$(git show -s --format='%(trailers:key=Signed-off-by,valueonly)' "$c" | lower)"
  # Only the hash is printed: the rest of a commit is untrusted text.
  if [[ -z "$email" || "$signed" != *"<$email>"* ]]; then
    echo "$c: no Signed-off-by with the author's email" >&2
    bad=$((bad + 1))
  fi
done

if [[ $bad -gt 0 ]]; then
  echo "$bad of $n commits are not signed off: git rebase --signoff, and see CONTRIBUTING.md" >&2
  exit 1
fi
echo "OK: $n commits signed off"
