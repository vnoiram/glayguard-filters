#!/usr/bin/env bash
# Copy every filter list into a static site directory with an index page.
# Usage: scripts/make-site.sh OUTPUT_DIR
set -euo pipefail

out="${1:?usage: $0 OUTPUT_DIR}"
cd "$(dirname "$0")/.."

mkdir -p "$out"
touch "$out/.nojekyll"

rows=""
for f in *.txt; do
  cp "$f" "$out/$f"
  n=$(grep -vcE '^[[:space:]]*($|#|!)' "$f" || true)
  rows+="<tr><td><a href=\"$f\">$f</a></td><td>$n</td></tr>"$'\n'
done

cat > "$out/index.html" <<EOF
<!doctype html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>glayguard-filters</title>
<style>
  body { font-family: system-ui, sans-serif; max-width: 48rem; margin: 2rem auto; padding: 0 1rem; line-height: 1.6; }
  table { border-collapse: collapse; width: 100%; }
  th, td { text-align: left; padding: .4rem .6rem; border-bottom: 1px solid #ccc; }
  td:last-child, th:last-child { text-align: right; }
</style>
</head>
<body>
<h1>glayguard-filters</h1>
<p>AdGuard Home 向けの DNS フィルタリストです。リンク先の URL を「DNS ブロックリスト」に追加してください。</p>
<table>
<thead><tr><th>リスト</th><th>ルール数</th></tr></thead>
<tbody>
$rows</tbody>
</table>
<p>Updated: $(date -u +%Y-%m-%dT%H:%M:%SZ)</p>
</body>
</html>
EOF

echo "site written to $out" >&2
