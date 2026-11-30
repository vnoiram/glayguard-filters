#!/usr/bin/env bash
# Merge every category list (*.txt) into a single AdGuard Home filter list.
# Comments and blank lines are dropped; duplicate rules are removed while
# keeping the first occurrence order.
#
# Usage: ./build.sh [-o OUTPUT]   (default: all-filters.txt)
set -euo pipefail

cd "$(dirname "$0")"

default_output="all-filters.txt"
output="$default_output"
while getopts "o:h" opt; do
  case "$opt" in
    o) output="$OPTARG" ;;
    h) sed -n '2,6p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) exit 2 ;;
  esac
done

inputs=()
for f in *.txt; do
  [[ "$f" == "$default_output" || "$f" == "$(basename "$output")" ]] && continue
  inputs+=("$f")
done
if [[ ${#inputs[@]} -eq 0 ]]; then
  echo "error: no input lists found" >&2
  exit 1
fi

tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT

{
  echo "! Title: glayguard-filters (all)"
  echo "! Sources: ${inputs[*]}"
  echo "! Generated: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  cat "${inputs[@]}" \
    | tr -d '\r' \
    | sed 's/[[:space:]]*$//' \
    | grep -vE '^[[:space:]]*($|#|!)' \
    | awk '!seen[$0]++'
} > "$tmp"

# Keep the existing file (and its timestamp) when only the Generated line differs.
strip_generated() { grep -v '^! Generated:' "$1"; }
if [[ -f "$output" ]] && cmp -s <(strip_generated "$tmp") <(strip_generated "$output"); then
  echo "$output is up to date" >&2
  exit 0
fi

chmod 644 "$tmp"
mv "$tmp" "$output"
trap - EXIT
echo "wrote $output ($(grep -vc '^!' "$output") rules from ${#inputs[@]} lists)" >&2
