#!/usr/bin/env bash
# Install VibeScan as an agent skill for Claude Code, OpenAI Codex and/or Cursor.
# All three read the same layout: <skills-dir>/vibescan/SKILL.md plus its scripts.
#
#   bash install.sh                       # Claude Code  -> ~/.claude/skills/vibescan
#   bash install.sh --codex               # Codex        -> ${CODEX_HOME:-~/.codex}/skills/vibescan
#   bash install.sh --cursor              # Cursor       -> ~/.cursor/skills/vibescan
#   bash install.sh --all                 # all three
#   bash install.sh /path/to/skills       # a custom skills directory (any agent)
#
# Flags and a path can be combined, e.g. `bash install.sh --codex --cursor`.
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ ! -f "$SRC/SKILL.md" ] || [ ! -d "$SRC/scripts" ]; then
  echo "error: run this from inside the vibescan repo (SKILL.md + scripts/ must be alongside it)" >&2
  exit 1
fi

ROOTS=()
for arg in "$@"; do
  case "$arg" in
    --claude) ROOTS+=("$HOME/.claude/skills") ;;
    --codex)  ROOTS+=("${CODEX_HOME:-$HOME/.codex}/skills") ;;
    --cursor) ROOTS+=("$HOME/.cursor/skills") ;;
    --all)    ROOTS+=("$HOME/.claude/skills" "${CODEX_HOME:-$HOME/.codex}/skills" "$HOME/.cursor/skills") ;;
    -h|--help) sed -n '2,11p' "$0"; exit 0 ;;
    -*) echo "error: unknown option $arg (use --claude, --codex, --cursor, --all or a path)" >&2; exit 2 ;;
    *)  ROOTS+=("$arg") ;;
  esac
done
[ ${#ROOTS[@]} -eq 0 ] && ROOTS=("$HOME/.claude/skills")

install_to() {
  local dest="$1/vibescan"
  mkdir -p "$dest"
  cp -R "$SRC/SKILL.md" "$SRC/scripts" "$SRC/assets" "$SRC/references" "$dest/"
  [ -d "$SRC/agents" ] && cp -R "$SRC/agents" "$dest/"          # Codex UI metadata
  # Pinned toolchain lock, version stamp and licences travel with the skill: without
  # vibescan.lock a fresh install runs unpinned; the licences are required for distribution.
  for f in vibescan.lock VERSION LICENSE THIRD_PARTY_LICENSES.md RELEASE_NOTES.md; do
    if [ -f "$SRC/$f" ]; then cp "$SRC/$f" "$dest/"; fi
  done
  chmod +x "$dest/scripts/"*.sh "$dest/scripts/scan.py" 2>/dev/null || true
  find "$dest" -name __pycache__ -type d -prune -exec rm -rf {} + 2>/dev/null || true
  echo "✓ VibeScan installed to $dest"
}

for r in "${ROOTS[@]}"; do install_to "$r"; done
echo "  Start a new agent session so it picks up the skill (Codex: \$vibescan; Cursor/Claude: just ask for a scan)."
