#!/usr/bin/env bash
# Print the number of checks per checklist and the total.
cd "$(dirname "$0")/../references"
total=0
for f in checklist-*.md; do n=$(grep -c '^### ' "$f"); total=$((total+n)); printf '%-36s %3d\n' "$f" "$n"; done
printf '%-36s %3d\n' "total" "$total"
