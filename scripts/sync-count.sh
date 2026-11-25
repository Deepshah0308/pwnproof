#!/usr/bin/env bash
# After adding or removing checks in references/, update every place that
# states the count (README, SKILL.md, site, adapters, badge).
#   ./scripts/sync-count.sh
set -euo pipefail
cd "$(dirname "$0")/.."

n() { grep -c '^### ' "references/checklist-$1.md"; }
total=$(( $(n auth-access) + $(n platform) + $(n injection-uploads) + $(n payments-logic) + $(n ai-llm) ))
# agents/openai.yaml always says "(N checks)"; it is the source of the old number.
old=$(grep -oE '[0-9]+ checks' agents/openai.yaml | grep -oE '[0-9]+')

files="README.md SKILL.md agents/openai.yaml adapters/web-builders/README.md adapters/web-builders/exploitless-lite.md docs/index.html docs/guide/index.html"
[ "$old" = "$total" ] || perl -pi -e "s/\\b$old\\b/$total/g" $files

# Per-checklist rows in the site's coverage table.
row() { perl -pi -e "s{(<td>$1</td><td class=\"n\">)\\d+}{\${1}$2}" docs/index.html; }
row "Auth and access" "$(n auth-access)"
row "Platform" "$(n platform)"
row "Injection and uploads" "$(n injection-uploads)"
row "Payments and logic" "$(n payments-logic)"
row "AI and LLM" "$(n ai-llm)"

echo "checks: $old -> $total"
[ "$old" != "$total" ] && grep -nw "$old" $files && echo "warning: '$old' still appears above; check it by hand" || true
[ "$old" = "$total" ] || cat <<EOF
Also update the GitHub repo description:
  gh repo edit --description "\$(gh repo view --json description -q .description | perl -pe 's/\\b$old\\b/$total/')"
EOF
