#!/usr/bin/env bash
# Replace the OWNER placeholder with your GitHub username in every file.
#   ./scripts/set-owner.sh your-github-username
set -euo pipefail
[ $# -eq 1 ] || { echo "usage: $0 <github-username>"; exit 1; }
[[ "$1" =~ ^[A-Za-z0-9-]+$ ]] || { echo "error: not a valid GitHub username"; exit 1; }
cd "$(dirname "$0")/.."
grep -rlI --exclude-dir=.git --exclude=set-owner.sh 'OWNER' . | while read -r f; do
  sed -i.bak "s/OWNER/$1/g" "$f" && rm -f "$f.bak"
  echo "updated $f"
done
