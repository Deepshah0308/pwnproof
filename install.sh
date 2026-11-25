#!/usr/bin/env bash
# Exploitless installer — copies the skill (SKILL.md + references/) into the
# skills folder of each AI coding agent you choose. Touches nothing else.
#
#   ./install.sh                     # auto: every agent found on this machine
#   ./install.sh claude codex        # specific agents (user-wide)
#   ./install.sh --project cursor    # into the current project instead
#   ./install.sh --list              # show targets and paths
#   ./install.sh --uninstall claude  # remove from an agent
set -euo pipefail

NAME="exploitless"
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCOPE="user"; ACTION="install"; TARGETS=()

# target | user-scope path | project-scope path | detection dir
TABLE="
claude   |$HOME/.claude/skills               |.claude/skills       |$HOME/.claude
agents   |$HOME/.agents/skills               |.agents/skills       |-
codex    |$HOME/.agents/skills               |.agents/skills       |$HOME/.codex
cursor   |$HOME/.cursor/skills               |.cursor/skills       |$HOME/.cursor
copilot  |$HOME/.copilot/skills              |.github/skills       |$HOME/.copilot
gemini   |$HOME/.gemini/skills               |.gemini/skills       |$HOME/.gemini
openclaw |$HOME/.openclaw/skills             |skills               |$HOME/.openclaw
hermes   |$HOME/.hermes/skills/security      |.hermes/skills       |$HOME/.hermes
cline    |$HOME/.cline/skills                |.cline/skills        |$HOME/.cline
opencode |$HOME/.config/opencode/skills      |.opencode/skills     |$HOME/.config/opencode
kiro     |$HOME/.kiro/skills                 |.kiro/skills         |$HOME/.kiro
"

say()  { printf '%s\n' "$*"; }
row()  { printf '%s\n' "$TABLE" | awk -F'|' -v t="$1" '{k=$1; gsub(/ /,"",k)} k==t {print}'; }
field(){ printf '%s' "$1" | awk -F'|' -v n="$2" '{gsub(/^ +| +$/,"",$n); print $n}'; }

usage() {
  sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'
  say ""; say "Targets:"; printf '%s\n' "$TABLE" | awk -F'|' 'NF>1{gsub(/ /,"",$1); printf "  %-9s user: %s\n", $1, $2}'
  say ""; say "Web builders (Lovable, Bolt, v0, Replit, Base44): see adapters/web-builders/README.md"
}

while [ $# -gt 0 ]; do
  case "$1" in
    --project) SCOPE="project" ;;
    --user) SCOPE="user" ;;
    --uninstall) ACTION="uninstall" ;;
    --list|-l|--help|-h) usage; exit 0 ;;
    all) TARGETS=(claude agents cursor copilot gemini openclaw hermes cline opencode kiro) ;;
    *) TARGETS+=("$1") ;;
  esac; shift
done

[ -f "$SRC/SKILL.md" ] || { say "error: run this from the exploitless repo (SKILL.md not found)"; exit 1; }

if [ ${#TARGETS[@]} -eq 0 ]; then
  if [ "$SCOPE" = "project" ]; then TARGETS=(agents claude)
  else
    TARGETS=(agents)   # ~/.agents/skills is read by Codex, OpenClaw, Gemini CLI and others
    for t in claude cursor copilot gemini openclaw hermes cline opencode kiro; do
      d=$(field "$(row $t)" 4); [ "$d" != "-" ] && [ -d "$d" ] && TARGETS+=("$t")
    done
  fi
fi

done_paths=""
for t in "${TARGETS[@]}"; do
  r=$(row "$t"); [ -n "$r" ] || { say "skip: unknown target '$t' (use --list)"; continue; }
  if [ "$SCOPE" = "project" ]; then rel=$(field "$r" 3); base="$PWD/$rel"; else rel=$(field "$r" 2); base="$rel"; fi
  [ -n "$rel" ] || { say "error: could not resolve path for '$t'"; exit 1; }
  dest="$base/$NAME"
  case " $done_paths " in *" $dest "*) continue ;; esac
  done_paths="$done_paths $dest"
  if [ "$ACTION" = "uninstall" ]; then
    if [ -f "$dest/SKILL.md" ]; then rm -rf "$dest"; say "removed  $t → $dest"; else say "absent   $t → $dest"; fi
    continue
  fi
  mkdir -p "$dest/references"
  cp "$SRC/SKILL.md" "$dest/SKILL.md"
  cp "$SRC"/references/*.md "$dest/references/"
  [ -d "$SRC/agents" ] && mkdir -p "$dest/agents" && cp "$SRC"/agents/* "$dest/agents/"
  say "installed $t → $dest"
done

if [ "$ACTION" = "install" ]; then
  say ""; say "Done. Restart your agent, then ask: \"Run an Exploitless security audit on this app.\""
fi
